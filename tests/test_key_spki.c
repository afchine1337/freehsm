/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_key_spki.c --- CKA_PUBLIC_KEY_INFO of public and private keys.
 *
 * It was accepted in a template, dropped, and answered
 * CKR_ATTRIBUTE_TYPE_INVALID when read.
 *
 *   (G) each type of generated pair: both halves give the same
 *       SubjectPublicKeyInfo, which holds the public key the standard
 *       attributes give; an HSS and a composite key give an empty one;
 *   (S) a sensitive private key gives it, and not its value, also once its
 *       public key object is gone; a secret key has none;
 *   (C) C_CreateObject: the key's own is taken, in another encoding too;
 *       another key's, a cut or a longer one are CKR_ATTRIBUTE_VALUE_INVALID
 *       and make no object;
 *   (U) the same in C_UnwrapKey, and in C_GenerateKeyPair, where no value can
 *       be right;
 *   (M) C_SetAttributeValue and C_CopyObject: checked on a private key,
 *       CKR_ATTRIBUTE_READ_ONLY on a public one;
 *   (F) a search by it finds both halves.
 * tests/test_unique_id.c covers a certificate's.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

#define CKR_OK                       0x000UL
#define CKR_ATTRIBUTE_READ_ONLY      0x010UL
#define CKR_ATTRIBUTE_SENSITIVE      0x011UL
#define CKR_ATTRIBUTE_TYPE_INVALID   0x012UL
#define CKR_ATTRIBUTE_VALUE_INVALID  0x013UL
#define CKR_BUFFER_TOO_SMALL         0x150UL
#define CKF_RW                       6UL
#define CKA_CLASS                    0x000UL
#define CKA_TOKEN                    0x001UL
#define CKA_VALUE                    0x011UL
#define CKA_KEY_TYPE                 0x100UL
#define CKA_ENCRYPT                  0x104UL
#define CKA_UNWRAP                   0x107UL
#define CKA_MODULUS                  0x120UL
#define CKA_MODULUS_BITS             0x121UL
#define CKA_PUBLIC_EXPONENT          0x122UL
#define CKA_PUBLIC_KEY_INFO          0x129UL
#define CKA_PRIME                    0x130UL
#define CKA_SUBPRIME                 0x131UL
#define CKA_BASE                     0x132UL
#define CKA_EC_PARAMS                0x180UL
#define CKA_EC_POINT                 0x181UL
#define CKA_PARAMETER_SET            0x61DUL

/* Test PINs, for a token this program makes in a throwaway directory. */
#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static CK_RV (*C_Initialize)(void*), (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID, CK_BYTE*, CK_ULONG, CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_DestroyObject)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE);
static CK_RV (*C_CopyObject)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG,
                             CK_OBJECT_HANDLE*);
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
static CK_RV (*C_SetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
static CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
static CK_RV (*C_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE*, CK_ULONG, CK_ULONG*);
static CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);
static CK_RV (*C_GenerateKeyPair)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_ATTRIBUTE*, CK_ULONG,
                                  CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*, CK_OBJECT_HANDLE*);
static CK_RV (*C_EncryptInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
static CK_RV (*C_Encrypt)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG*);
static CK_RV (*C_UnwrapKey)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE, CK_BYTE*,
                            CK_ULONG, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-72s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_SESSION_HANDLE s;
static CK_BYTE yes = 1, no = 0;
static CK_ULONG c_pub = 2, c_priv = 3, c_sec = 4, k_ec = 3, k_aes = 0x1F, k_hss = 0x46;
static CK_BYTE p256[] = { 0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07 };

#define BUF 4096
/* An attribute of h into out; its length, or -1 when the call fails. */
static long get(CK_OBJECT_HANDLE h, CK_ULONG type, CK_BYTE out[BUF]) {
    CK_ATTRIBUTE q = { type, out, BUF };
    return C_GetAttributeValue(s, h, &q, 1) == CKR_OK ? (long)q.ulValueLen : -1;
}
static int spki_is(CK_OBJECT_HANDLE h, const CK_BYTE *want, CK_ULONG wl) {
    static CK_BYTE b[BUF];
    const long l = get(h, CKA_PUBLIC_KEY_INFO, b);
    return l >= 0 && (CK_ULONG)l == wl && (wl == 0 || memcmp(b, want, wl) == 0);
}
static int holds(const CK_BYTE *a, long al, const CK_BYTE *b, long bl) {
    for (long i = 0; bl > 0 && i + bl <= al; ++i)
        if (memcmp(a + i, b, (size_t)bl) == 0) return 1;
    return 0;
}
/* How many objects match; the first two in h. */
static CK_ULONG find(CK_ATTRIBUTE *t, CK_ULONG n, CK_OBJECT_HANDLE h[2]) {
    CK_OBJECT_HANDLE f[64]; CK_ULONG got = 0;
    if (C_FindObjectsInit(s, t, n) != CKR_OK) return (CK_ULONG)-1;
    (void)C_FindObjects(s, f, 64, &got);
    (void)C_FindObjectsFinal(s);
    if (h) { h[0] = got > 0 ? f[0] : 0; h[1] = got > 1 ? f[1] : 0; }
    return got;
}

/* A P-256 key made outside the module, in every form the test needs. */
typedef struct {
    CK_BYTE d[32], point[67], p8[256];
    CK_ULONG p8l;
    CK_BYTE *spki, *comp;          /* uncompressed point, compressed point */
    CK_ULONG sl, cl;
} eckey;
static int ec_make(eckey *k) {
    EVP_PKEY *pk = EVP_EC_gen("P-256");
    BIGNUM *d = NULL;
    size_t pl = 0;
    unsigned char *p8 = NULL;
    memset(k, 0, sizeof *k);
    k->point[0] = 0x04; k->point[1] = 65;
    int good = pk && EVP_PKEY_get_bn_param(pk, OSSL_PKEY_PARAM_PRIV_KEY, &d) == 1
        && BN_bn2binpad(d, k->d, 32) == 32
        && EVP_PKEY_get_octet_string_param(pk, OSSL_PKEY_PARAM_PUB_KEY, k->point + 2, 65, &pl) == 1
        && pl == 65;
    if (good) {
        PKCS8_PRIV_KEY_INFO *inf = EVP_PKEY2PKCS8(pk);
        const int l = inf ? i2d_PKCS8_PRIV_KEY_INFO(inf, &p8) : 0;
        PKCS8_PRIV_KEY_INFO_free(inf);
        good = l > 0 && l <= (int)sizeof k->p8 - 8;
        if (good) { memcpy(k->p8, p8, (size_t)l); k->p8l = (CK_ULONG)(l + 7) / 8 * 8; }
        OPENSSL_free(p8);
    }
    if (good) {
        const int l = i2d_PUBKEY(pk, &k->spki);
        k->sl = l > 0 ? (CK_ULONG)l : 0;
        /* The same SPKI by hand, its point compressed: 32 bytes less. */
        good = k->sl == 91 && (k->comp = OPENSSL_malloc(59)) != NULL;
        if (good) {
            memcpy(k->comp, k->spki, 27);
            k->comp[1] = 57; k->comp[24] = 34;
            k->comp[26] = (CK_BYTE)(2 + (k->point[66] & 1));
            memcpy(k->comp + 27, k->point + 3, 32);
            k->cl = 59;
        }
    }
    BN_clear_free(d);
    EVP_PKEY_free(pk);
    return good;
}
/* The key's private or public half imported, with this CKA_PUBLIC_KEY_INFO
 * (none when NULL). */
static CK_RV import(const eckey *k, int priv, const void *spki, CK_ULONG sl, CK_OBJECT_HANDLE *h) {
    CK_ATTRIBUTE t[] = { { CKA_CLASS, priv ? &c_priv : &c_pub, sizeof(CK_ULONG) },
                         { CKA_KEY_TYPE, &k_ec, sizeof k_ec }, { CKA_TOKEN, &no, 1 },
                         { CKA_EC_PARAMS, p256, sizeof p256 },
                         { priv ? CKA_VALUE : CKA_EC_POINT, priv ? (void*)k->d : (void*)k->point,
                           priv ? 32 : 67 },
                         { CKA_PUBLIC_KEY_INFO, (void*)spki, sl } };
    *h = 0;
    return C_CreateObject(s, t, spki ? 6 : 5, h);
}

/* p of ffdhe2048, and (p - 1) / 2. */
static int ffdhe(CK_BYTE p[256], CK_BYTE q[256]) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);
    EVP_PKEY *k = NULL;
    BIGNUM *bp = NULL, *bq = BN_new();
    const int good = c && bq && EVP_PKEY_keygen_init(c) == 1
        && EVP_PKEY_CTX_set_group_name(c, "ffdhe2048") == 1 && EVP_PKEY_keygen(c, &k) == 1
        && EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_FFC_P, &bp) == 1
        && BN_rshift1(bq, bp) == 1
        && BN_bn2binpad(bp, p, 256) == 256 && BN_bn2binpad(bq, q, 256) == 256;
    BN_free(bp); BN_free(bq);
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
    return good;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_CreateObject); SYM(C_DestroyObject);
    SYM(C_CopyObject); SYM(C_GetAttributeValue); SYM(C_SetAttributeValue);
    SYM(C_FindObjectsInit); SYM(C_FindObjects); SYM(C_FindObjectsFinal);
    SYM(C_GenerateKeyPair); SYM(C_EncryptInit); SYM(C_Encrypt); SYM(C_UnwrapKey);

    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "spki", 4);
    if (C_Initialize(NULL) || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN)) || C_Logout(s)
        || C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "setup\n"); return 2;
    }
    printf("CKA_PUBLIC_KEY_INFO of public and private keys\n\n");

    static CK_BYTE a[BUF], b[BUF], v[BUF];
    static CK_BYTE p[256], q[256];
    static eckey k1, k2;
    CK_BYTE g2 = 2, e65537[3] = { 1, 0, 1 };
    CK_BYTE ed[] = { 0x06,0x03,0x2b,0x65,0x70 }, x[] = { 0x06,0x03,0x2b,0x65,0x6e };
    CK_ULONG bits = 2048, set2 = 2, set3 = 3;
    char what[160];
    CK_RV rv;
    if (!ffdhe(p, q) || !ec_make(&k1) || !ec_make(&k2)) { fprintf(stderr, "keys\n"); return 2; }

    printf("(G) generated pairs\n");
    {
        /* opt: a profile or a provider may not offer it. from: the attribute
         * that gives the public key; skip: what wraps it there. */
        struct { const char *name; CK_ULONG mech; int opt; CK_ATTRIBUTE t[3]; CK_ULONG n;
                 CK_ULONG from, skip; } K[] = {
            { "RSA 2048", 0x0000, 0, { { CKA_MODULUS_BITS, &bits, sizeof bits },
                                       { CKA_PUBLIC_EXPONENT, e65537, 3 } }, 2, CKA_MODULUS, 0 },
            { "EC P-256", 0x1040, 0, { { CKA_EC_PARAMS, p256, sizeof p256 } }, 1, CKA_EC_POINT, 2 },
            { "Ed25519",  0x1055, 0, { { CKA_EC_PARAMS, ed, sizeof ed } }, 1, CKA_EC_POINT, 0 },
            { "X25519",   0x1056, 1, { { CKA_EC_PARAMS, x, sizeof x } }, 1, CKA_EC_POINT, 0 },
            { "DH",       0x0020, 0, { { CKA_PRIME, p, 256 }, { CKA_BASE, &g2, 1 } }, 2, CKA_VALUE, 0 },
            { "X9.42 DH", 0x0030, 0, { { CKA_PRIME, p, 256 }, { CKA_BASE, &g2, 1 },
                                       { CKA_SUBPRIME, q, 256 } }, 3, CKA_VALUE, 0 },
            { "ML-KEM-768", 0x000F, 0, { { CKA_PARAMETER_SET, &set2, sizeof set2 } }, 1, CKA_VALUE, 0 },
            { "ML-DSA-65",  0x001C, 0, { { CKA_PARAMETER_SET, &set2, sizeof set2 } }, 1, CKA_VALUE, 0 },
            { "SLH-DSA-SHA2-128f", 0x002D, 0, { { CKA_PARAMETER_SET, &set3, sizeof set3 } }, 1, CKA_VALUE, 0 },
            { "the composite", 0x80004202UL, 1, { { CKA_TOKEN, &no, 1 } }, 1, 0, 0 },
        };
        for (size_t i = 0; i < sizeof K / sizeof K[0]; ++i) {
            CK_MECHANISM m = { K[i].mech, NULL, 0 };
            CK_ATTRIBUTE vt = { CKA_TOKEN, &no, 1 };
            CK_OBJECT_HANDLE hp = 0, hk = 0;
            rv = C_GenerateKeyPair(s, &m, K[i].t, K[i].n, &vt, 1, &hp, &hk);
            if (rv != CKR_OK && K[i].opt) { printf("  %s: not offered here\n", K[i].name); continue; }
            const long al = get(hp, CKA_PUBLIC_KEY_INFO, a), bl = get(hk, CKA_PUBLIC_KEY_INFO, b);
            if (!K[i].from) {
                snprintf(what, sizeof what, "%s: empty on both halves (%ld, %ld)", K[i].name, al, bl);
                ok(rv == CKR_OK && al == 0 && bl == 0, what);
            } else {
                const long vl = get(hp, K[i].from, v) - (long)K[i].skip;
                snprintf(what, sizeof what, "%s: the same on both halves, and its key (0x%lx, %ld, %ld)",
                         K[i].name, rv, al, bl);
                ok(rv == CKR_OK && al > 0 && al == bl && memcmp(a, b, (size_t)al) == 0
                   && a[0] == 0x30 && vl >= 32 && holds(a, al, v + K[i].skip, vl), what);
            }
            (void)C_DestroyObject(s, hp);
            (void)C_DestroyObject(s, hk);
        }
        /* L = 1, LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8, I, T[1]. */
        CK_BYTE hss[60] = { 0,0,0,1, 0,0,0,5, 0,0,0,4, 7,7,7 };
        CK_ATTRIBUTE t[] = { { CKA_CLASS, &c_pub, sizeof c_pub }, { CKA_KEY_TYPE, &k_hss, sizeof k_hss },
                             { CKA_TOKEN, &no, 1 }, { CKA_VALUE, hss, sizeof hss },
                             { CKA_PUBLIC_KEY_INFO, k1.spki, k1.sl } };
        CK_OBJECT_HANDLE h = 0;
        rv = C_CreateObject(s, t, 4, &h);
        snprintf(what, sizeof what, "an HSS public key: empty (0x%lx)", rv);
        ok(rv == CKR_OK && spki_is(h, NULL, 0), what);
        (void)C_DestroyObject(s, h);
        ok(C_CreateObject(s, t, 5, &h) == CKR_ATTRIBUTE_TYPE_INVALID,
           "  and one given with it: CKR_ATTRIBUTE_TYPE_INVALID");
    }

    /* The pair the rest works on, and a secret key. */
    CK_OBJECT_HANDLE pub = 0, prv = 0, kek = 0, h = 0, two[2];
    CK_MECHANISM ec = { 0x1040UL, NULL, 0 };
    CK_BYTE kv[32]; memset(kv, 0x5a, sizeof kv);
    {
        CK_ATTRIBUTE pt[] = { { CKA_TOKEN, &yes, 1 }, { CKA_EC_PARAMS, p256, sizeof p256 } };
        CK_ATTRIBUTE vt = { CKA_TOKEN, &yes, 1 };
        CK_ATTRIBUTE kt[] = { { CKA_CLASS, &c_sec, sizeof c_sec }, { CKA_KEY_TYPE, &k_aes, sizeof k_aes },
                              { CKA_VALUE, kv, 32 }, { CKA_TOKEN, &no, 1 },
                              { CKA_ENCRYPT, &yes, 1 }, { CKA_UNWRAP, &yes, 1 } };
        if (C_GenerateKeyPair(s, &ec, pt, 2, &vt, 1, &pub, &prv) || C_CreateObject(s, kt, 6, &kek)) {
            fprintf(stderr, "pair\n"); return 2;
        }
    }
    const long al = get(pub, CKA_PUBLIC_KEY_INFO, a);
    if (al <= 0) { fprintf(stderr, "no CKA_PUBLIC_KEY_INFO\n"); return 1; }
    const CK_ULONG l = (CK_ULONG)al;

    printf("\n(F) a search by it\n");
    {
        CK_ATTRIBUTE f = { CKA_PUBLIC_KEY_INFO, a, l };
        ok(find(&f, 1, two) == 2 && ((two[0] == pub && two[1] == prv) || (two[0] == prv && two[1] == pub)),
           "finds both halves, and nothing else");
    }

    printf("\n(M) C_SetAttributeValue and C_CopyObject\n");
    {
        CK_ATTRIBUTE own = { CKA_PUBLIC_KEY_INFO, a, l }, other = { CKA_PUBLIC_KEY_INFO, k1.spki, k1.sl };
        ok(C_SetAttributeValue(s, prv, &own, 1) == CKR_OK && spki_is(prv, a, l),
           "a private key's own: CKR_OK");
        ok(C_SetAttributeValue(s, prv, &other, 1) == CKR_ATTRIBUTE_VALUE_INVALID && spki_is(prv, a, l),
           "another key's: CKR_ATTRIBUTE_VALUE_INVALID, and it stays");
        ok(C_SetAttributeValue(s, pub, &own, 1) == CKR_ATTRIBUTE_READ_ONLY,
           "on the public key: CKR_ATTRIBUTE_READ_ONLY");
        ok(C_SetAttributeValue(s, kek, &own, 1) == CKR_ATTRIBUTE_TYPE_INVALID,
           "on a secret key: CKR_ATTRIBUTE_TYPE_INVALID");
        CK_ATTRIBUTE ct[] = { { CKA_TOKEN, &no, 1 }, own };
        ok(C_CopyObject(s, prv, ct, 2, &h) == CKR_OK && spki_is(h, a, l), "a copy given its own has it");
        ct[1] = other;
        ok(C_CopyObject(s, prv, ct, 2, &h) == CKR_ATTRIBUTE_VALUE_INVALID,
           "a copy given another's: CKR_ATTRIBUTE_VALUE_INVALID");
        ct[1] = own;
        ok(C_CopyObject(s, pub, ct, 2, &h) == CKR_ATTRIBUTE_READ_ONLY,
           "a copy of the public key: CKR_ATTRIBUTE_READ_ONLY");
    }

    printf("\n(S) a sensitive private key\n");
    {
        CK_ATTRIBUTE val = { CKA_VALUE, v, BUF }, q0 = { CKA_PUBLIC_KEY_INFO, NULL, 0 };
        ok(C_DestroyObject(s, pub) == CKR_OK && spki_is(prv, a, l),
           "gives it without the public key object");
        ok(C_GetAttributeValue(s, prv, &val, 1) == CKR_ATTRIBUTE_SENSITIVE, "  and not its value");
        ok(C_GetAttributeValue(s, prv, &q0, 1) == CKR_OK && q0.ulValueLen == l,
           "a size query gives its length");
        q0.pValue = v; q0.ulValueLen = l - 1;
        ok(C_GetAttributeValue(s, prv, &q0, 1) == CKR_BUFFER_TOO_SMALL && q0.ulValueLen == (CK_ULONG)-1,
           "a buffer too small: CKR_BUFFER_TOO_SMALL");
        q0.pValue = NULL; q0.ulValueLen = 0;
        ok(C_GetAttributeValue(s, kek, &q0, 1) == CKR_ATTRIBUTE_TYPE_INVALID,
           "a secret key has none: CKR_ATTRIBUTE_TYPE_INVALID");
    }

    printf("\n(C) C_CreateObject\n");
    for (int priv = 1; priv >= 0; --priv) {
        const char *half = priv ? "private" : "public";
        CK_BYTE longer[92];
        memcpy(longer, k1.spki, 91); longer[91] = 0;
        #define SAY(m) (snprintf(what, sizeof what, "%s key %s", half, (m)), what)
        ok(import(&k1, priv, NULL, 0, &h) == CKR_OK && spki_is(h, k1.spki, k1.sl), SAY("without it: computed"));
        ok(import(&k1, priv, k1.spki, k1.sl, &h) == CKR_OK && spki_is(h, k1.spki, k1.sl), SAY("with its own"));
        ok(import(&k1, priv, "", 0, &h) == CKR_OK && spki_is(h, k1.spki, k1.sl), SAY("with an empty one: computed"));
        ok(import(&k1, priv, k1.comp, k1.cl, &h) == CKR_OK && spki_is(h, k1.spki, k1.sl),
           SAY("with its own, the point compressed"));
        const CK_ULONG before = find(NULL, 0, NULL);
        ok(import(&k1, priv, k2.spki, k2.sl, &h) == CKR_ATTRIBUTE_VALUE_INVALID, SAY("with another's: refused"));
        ok(import(&k1, priv, k1.spki, k1.sl - 1, &h) == CKR_ATTRIBUTE_VALUE_INVALID
           && import(&k1, priv, longer, 92, &h) == CKR_ATTRIBUTE_VALUE_INVALID,
           SAY("with its own cut, or a byte longer: refused"));
        ok(find(NULL, 0, NULL) == before, "  and no object is left");
    }

    printf("\n(U) C_UnwrapKey and C_GenerateKeyPair\n");
    {
        CK_MECHANISM kw = { 0x2109UL /* CKM_AES_KEY_WRAP */, NULL, 0 };
        CK_BYTE blob[272]; CK_ULONG bl = sizeof blob;
        CK_ATTRIBUTE t[] = { { CKA_CLASS, &c_priv, sizeof c_priv }, { CKA_KEY_TYPE, &k_ec, sizeof k_ec },
                             { CKA_TOKEN, &no, 1 }, { CKA_PUBLIC_KEY_INFO, k1.spki, k1.sl } };
        rv = C_EncryptInit(s, &kw, kek);
        if (rv == CKR_OK) rv = C_Encrypt(s, k1.p8, k1.p8l, blob, &bl);
        if (rv != CKR_OK) { fprintf(stderr, "the blob: 0x%lx\n", rv); return 2; }
        ok(C_UnwrapKey(s, &kw, kek, blob, bl, t, 4, &h) == CKR_OK && spki_is(h, k1.spki, k1.sl),
           "unwrapped with its own");
        const CK_ULONG before = find(NULL, 0, NULL);
        t[3].pValue = k2.spki; t[3].ulValueLen = k2.sl;
        ok(C_UnwrapKey(s, &kw, kek, blob, bl, t, 4, &h) == CKR_ATTRIBUTE_VALUE_INVALID,
           "unwrapped with another's: CKR_ATTRIBUTE_VALUE_INVALID");
        CK_ATTRIBUTE pt[] = { { CKA_TOKEN, &no, 1 }, { CKA_EC_PARAMS, p256, sizeof p256 }, t[3] };
        CK_ATTRIBUTE vt[] = { { CKA_TOKEN, &no, 1 }, t[3] };
        CK_OBJECT_HANDLE hp = 0, hk = 0;
        ok(C_GenerateKeyPair(s, &ec, pt, 3, vt, 1, &hp, &hk) == CKR_ATTRIBUTE_VALUE_INVALID
           && C_GenerateKeyPair(s, &ec, pt, 2, vt, 2, &hp, &hk) == CKR_ATTRIBUTE_VALUE_INVALID,
           "generated with one, in either template: CKR_ATTRIBUTE_VALUE_INVALID");
        ok(find(NULL, 0, NULL) == before, "  and no object is left");
    }

    OPENSSL_free(k1.spki); OPENSSL_free(k1.comp); OPENSSL_free(k2.spki); OPENSSL_free(k2.comp);
    OPENSSL_cleanse(&k1, sizeof k1); OPENSSL_cleanse(&k2, sizeof k2);
    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
