/* ===========================================================================
 * Copyright 2027 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_pqc_seed.c --- CKA_SEED of ML-KEM and ML-DSA private keys.
 *
 * PKCS#11 v3.2 §6.67.3 and §6.68.3 give these keys a seed beside CKA_VALUE,
 * with the same protection, and §6.67.4 and §6.68.4 have the key pair
 * generation contribute it. The attribute was CKR_ATTRIBUTE_TYPE_INVALID on
 * every key, and the seed given at an import was checked, then dropped.
 *
 *   (G) the six parameter sets, generated: a key that is neither sensitive
 *       nor unextractable gives a seed of the right length, which libcrypto
 *       expands to the key's CKA_VALUE; sensitive, or not extractable, or
 *       both, it is CKR_ATTRIBUTE_SENSITIVE, and nothing is written;
 *   (I) imported: the seed given reads back; without one, the key has none;
 *       a withheld key answers the same in both cases;
 *   (C) a copy has the seed, and so has a key wrapped and unwrapped;
 *   (R) it is read-only, no generation takes one, a search finds a key by it
 *       only where it can be read, a short buffer is refused, and the other
 *       objects have none;
 *   (T) strict mode, this program again on the same token: withheld on a key
 *       that gave it in permissive mode.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

#define CKR_OK                       0x000UL
#define CKR_ATTRIBUTE_READ_ONLY      0x010UL
#define CKR_ATTRIBUTE_SENSITIVE      0x011UL
#define CKR_ATTRIBUTE_TYPE_INVALID   0x012UL
#define CKR_TEMPLATE_INCONSISTENT    0x0D1UL
#define CKR_BUFFER_TOO_SMALL         0x150UL
#define CKF_RW                       6UL
#define NONE                         ((CK_ULONG)-1)

#define CKK_ML_KEM                   0x49UL
#define CKK_ML_DSA                   0x4AUL

#define CKA_CLASS                    0x000UL
#define CKA_TOKEN                    0x001UL
#define CKA_LABEL                    0x003UL
#define CKA_VALUE                    0x011UL
#define CKA_KEY_TYPE                 0x100UL
#define CKA_SENSITIVE                0x103UL
#define CKA_WRAP                     0x106UL
#define CKA_UNWRAP                   0x107UL
#define CKA_EXTRACTABLE              0x162UL
#define CKA_PARAMETER_SET            0x61DUL
#define CKA_SEED                     0x637UL

#define CKM_ML_KEM_KEY_PAIR_GEN      0x000FUL
#define CKM_ML_DSA_KEY_PAIR_GEN      0x001CUL
#define CKM_SLH_DSA_KEY_PAIR_GEN     0x002DUL
#define CKM_AES_KEY_WRAP_KWP         0x210BUL

/* Test PINs, for a token this program makes in a throwaway directory. */
#define SO_PIN    "sopin1234"
#define USER_PIN  "userpin1234"
#define TOKEN_KEY "pqc-seed"

static CK_RV (*C_Initialize)(void*), (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID, CK_BYTE*, CK_ULONG, CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_GenerateKeyPair)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_ATTRIBUTE*, CK_ULONG,
                                  CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*, CK_OBJECT_HANDLE*);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_CopyObject)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
static CK_RV (*C_SetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
static CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
static CK_RV (*C_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE*, CK_ULONG, CK_ULONG*);
static CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);
static CK_RV (*C_WrapKey)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE,
                          CK_BYTE*, CK_ULONG*);
static CK_RV (*C_UnwrapKey)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE, CK_BYTE*, CK_ULONG,
                            CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-74s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_SESSION_HANDLE s;
static CK_BYTE yes = 1, no = 0;
static CK_ULONG c_prv = 3, c_sec = 4, k_aes = 0x1F;

static const struct { const char *name; CK_ULONG gen, kt, ps, seed; } K[] = {
    { "ML-KEM-512",  CKM_ML_KEM_KEY_PAIR_GEN, CKK_ML_KEM, 1, 64 },
    { "ML-KEM-768",  CKM_ML_KEM_KEY_PAIR_GEN, CKK_ML_KEM, 2, 64 },
    { "ML-KEM-1024", CKM_ML_KEM_KEY_PAIR_GEN, CKK_ML_KEM, 3, 64 },
    { "ML-DSA-44",   CKM_ML_DSA_KEY_PAIR_GEN, CKK_ML_DSA, 1, 32 },
    { "ML-DSA-65",   CKM_ML_DSA_KEY_PAIR_GEN, CKK_ML_DSA, 2, 32 },
    { "ML-DSA-87",   CKM_ML_DSA_KEY_PAIR_GEN, CKK_ML_DSA, 3, 32 },
};
#define NK (sizeof K / sizeof K[0])

static CK_RV get(CK_OBJECT_HANDLE h, CK_ULONG type, CK_BYTE *buf, CK_ULONG cap, CK_ULONG *len) {
    CK_ATTRIBUTE a = { type, buf, cap };
    CK_RV rv = C_GetAttributeValue(s, h, &a, 1);
    *len = a.ulValueLen;
    return rv;
}

/* The size query and the read both answer `want`, and nothing is written. */
static int refused(CK_OBJECT_HANDLE h, CK_RV want) {
    CK_BYTE buf[64], clean[64];
    CK_ULONG l0 = 0, l1 = 0;
    memset(buf, 0xA5, sizeof buf); memset(clean, 0xA5, sizeof clean);
    const CK_RV r0 = get(h, CKA_SEED, NULL, 0, &l0), r1 = get(h, CKA_SEED, buf, sizeof buf, &l1);
    const int good = r0 == want && r1 == want && l0 == NONE && l1 == NONE
                  && memcmp(buf, clean, sizeof buf) == 0;
    if (!good) printf("    size query 0x%lx, read 0x%lx\n", r0, r1);
    return good;
}

/* The seed reads back, and is `want` when one is given. */
static int gives(CK_OBJECT_HANDLE h, CK_ULONG n, const CK_BYTE *want, CK_BYTE *out) {
    CK_BYTE buf[80];
    CK_ULONG l0 = 0, l1 = 0;
    const CK_RV r0 = get(h, CKA_SEED, NULL, 0, &l0), r1 = get(h, CKA_SEED, buf, sizeof buf, &l1);
    const int good = r0 == CKR_OK && r1 == CKR_OK && l0 == n && l1 == n
                  && (!want || memcmp(buf, want, n) == 0);
    if (!good) printf("    size query 0x%lx (%lu), read 0x%lx (%lu)\n", r0, l0, r1, l1);
    if (good && out) memcpy(out, buf, n);
    return good;
}

static size_t expand(const char *alg, CK_BYTE *seed, size_t sl, CK_BYTE *out, size_t cap) {
    EVP_PKEY *k = NULL;
    size_t n = cap;
    OSSL_PARAM p[2] = { OSSL_PARAM_construct_octet_string("seed", seed, sl),
                        OSSL_PARAM_construct_end() };
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    if (!c || EVP_PKEY_fromdata_init(c) != 1
        || EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, p) != 1
        || EVP_PKEY_get_raw_private_key(k, out, &n) != 1) n = 0;
    EVP_PKEY_free(k); EVP_PKEY_CTX_free(c);
    return n;
}

static CK_RV gen(size_t i, int sens, int extr, int token, CK_OBJECT_HANDLE *pub, CK_OBJECT_HANDLE *prv) {
    CK_MECHANISM m = { K[i].gen, NULL, 0 };
    CK_ULONG ps = K[i].ps;
    CK_ATTRIBUTE pt[] = { { CKA_TOKEN, &no, 1 }, { CKA_PARAMETER_SET, &ps, sizeof ps } };
    CK_ATTRIBUTE vt[] = { { CKA_TOKEN, token ? &yes : &no, 1 }, { CKA_SENSITIVE, sens ? &yes : &no, 1 },
                          { CKA_EXTRACTABLE, extr ? &yes : &no, 1 },
                          { CKA_LABEL, (void *)TOKEN_KEY, strlen(TOKEN_KEY) } };
    *pub = *prv = 0;
    return C_GenerateKeyPair(s, &m, pt, 2, vt, 4, pub, prv);
}

/* seed NULL: none given. */
static CK_RV import(size_t i, CK_BYTE *value, CK_ULONG n, CK_BYTE *seed, int sens, CK_OBJECT_HANDLE *h) {
    CK_ULONG kt = K[i].kt, ps = K[i].ps;
    CK_ATTRIBUTE t[] = { { CKA_CLASS, &c_prv, sizeof c_prv }, { CKA_KEY_TYPE, &kt, sizeof kt },
                         { CKA_TOKEN, &no, 1 }, { CKA_PARAMETER_SET, &ps, sizeof ps },
                         { CKA_SENSITIVE, sens ? &yes : &no, 1 }, { CKA_EXTRACTABLE, &yes, 1 },
                         { CKA_VALUE, value, n }, { CKA_SEED, seed, K[i].seed } };
    *h = 0;
    return C_CreateObject(s, t, seed ? 8 : 7, h);
}

/* How many objects have this seed; the last one in *h. */
static CK_ULONG find(CK_BYTE *seed, CK_ULONG n, CK_OBJECT_HANDLE *h) {
    CK_ATTRIBUTE f = { CKA_SEED, seed, n };
    CK_OBJECT_HANDLE got[8] = { 0 };
    CK_ULONG c = 0;
    if (C_FindObjectsInit(s, &f, 1) != CKR_OK) return NONE;
    if (C_FindObjects(s, got, 8, &c) != CKR_OK) c = NONE;
    (void)C_FindObjectsFinal(s);
    if (c > 0 && c <= 8) *h = got[c - 1];
    return c;
}

static int open_user(int init) {
    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "pqcseed", 7);
    if (C_Initialize(NULL)
        || (init && C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label))
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || (init && (C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
                     || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN)) || C_Logout(s)))
        || C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "token setup\n"); return 0;
    }
    return 1;
}

static int permissive(void) {
    static CK_BYTE value[5000], made[5000], blob[6000];
    CK_BYTE seed[64], other[64];
    CK_OBJECT_HANDLE pub = 0, prv = 0, h = 0, h2 = 0;
    CK_ULONG l = 0;
    CK_RV rv;
    char what[160];
    if (!open_user(1)) return 2;

    printf("(G) generated\n");
    for (size_t i = 0; i < NK; ++i) {
        rv = gen(i, 0, 1, 0, &pub, &prv);
        int a = rv == CKR_OK && gives(prv, K[i].seed, NULL, seed)
             && get(prv, CKA_VALUE, value, sizeof value, &l) == CKR_OK;
        a = a && expand(K[i].name, seed, K[i].seed, made, sizeof made) == l && memcmp(made, value, l) == 0;
        snprintf(what, sizeof what, "%s: gives its seed, %lu bytes, and it is the key's (0x%lx)",
                 K[i].name, K[i].seed, rv);
        ok(a, what);
        a = 1;
        for (int k = 0; k < 3; ++k)   /* sensitive only, both, not extractable only */
            a = gen(i, k != 2, k == 0, 0, &pub, &prv) == CKR_OK && refused(prv, CKR_ATTRIBUTE_SENSITIVE) && a;
        snprintf(what, sizeof what, "%s: sensitive or not extractable: SENSITIVE", K[i].name);
        ok(a, what);
    }

    printf("\n(I) imported\n");
    for (size_t i = 0; i < NK; ++i) {
        for (size_t j = 0; j < 64; ++j) seed[j] = (CK_BYTE)(j * 5 + i + 1);
        const CK_ULONG n = expand(K[i].name, seed, K[i].seed, value, sizeof value);
        rv = n ? import(i, value, n, seed, 0, &h) : 0xFFFFUL;
        int a = rv == CKR_OK && gives(h, K[i].seed, seed, NULL)
             && get(h, CKA_VALUE, made, sizeof made, &l) == CKR_OK && l == n && memcmp(made, value, n) == 0;
        snprintf(what, sizeof what, "%s: with its seed: both read back (0x%lx)", K[i].name, rv);
        ok(a, what);
        rv = import(i, value, n, NULL, 0, &h);
        snprintf(what, sizeof what, "%s: without: TYPE_INVALID, it has none (0x%lx)", K[i].name, rv);
        ok(rv == CKR_OK && refused(h, CKR_ATTRIBUTE_TYPE_INVALID), what);
        a = import(i, value, n, seed, 1, &h) == CKR_OK && refused(h, CKR_ATTRIBUTE_SENSITIVE);
        a = a && import(i, value, n, NULL, 1, &h) == CKR_OK && refused(h, CKR_ATTRIBUTE_SENSITIVE);
        snprintf(what, sizeof what, "%s: sensitive, with or without: SENSITIVE", K[i].name);
        ok(a, what);
    }

    printf("\n(C) copied, wrapped and unwrapped\n");
    CK_OBJECT_HANDLE kek = 0;
    {
        CK_BYTE kv[32]; memset(kv, 0x5a, sizeof kv);
        CK_ATTRIBUTE t[] = { { CKA_CLASS, &c_sec, sizeof c_sec }, { CKA_KEY_TYPE, &k_aes, sizeof k_aes },
                             { CKA_VALUE, kv, 32 }, { CKA_TOKEN, &no, 1 },
                             { CKA_WRAP, &yes, 1 }, { CKA_UNWRAP, &yes, 1 } };
        ok(C_CreateObject(s, t, 6, &kek) == CKR_OK, "a wrapping key");
    }
    for (size_t i = 1; i < NK; i += 3) {       /* ML-KEM-768, ML-DSA-65 */
        for (size_t j = 0; j < 64; ++j) seed[j] = (CK_BYTE)(j * 3 + i + 101);
        const CK_ULONG n = expand(K[i].name, seed, K[i].seed, value, sizeof value);
        CK_ULONG kt = K[i].kt;
        CK_ATTRIBUTE ct = { CKA_TOKEN, &no, 1 };
        rv = n ? import(i, value, n, seed, 0, &h) : 0xFFFFUL;
        snprintf(what, sizeof what, "%s: a copy has the seed", K[i].name);
        ok(rv == CKR_OK && C_CopyObject(s, h, &ct, 1, &h2) == CKR_OK && gives(h2, K[i].seed, seed, NULL), what);
        CK_MECHANISM kw = { CKM_AES_KEY_WRAP_KWP, NULL, 0 };
        CK_ATTRIBUTE ut[] = { { CKA_CLASS, &c_prv, sizeof c_prv }, { CKA_KEY_TYPE, &kt, sizeof kt },
                              { CKA_TOKEN, &no, 1 }, { CKA_SENSITIVE, &no, 1 }, { CKA_EXTRACTABLE, &yes, 1 } };
        CK_ULONG bl = sizeof blob;
        rv = C_WrapKey(s, &kw, kek, h, blob, &bl);
        CK_RV r2 = rv == CKR_OK ? C_UnwrapKey(s, &kw, kek, blob, bl, ut, 5, &h2) : 0xFFFFUL;
        snprintf(what, sizeof what, "%s: and so has the key unwrapped (0x%lx 0x%lx)", K[i].name, rv, r2);
        ok(r2 == CKR_OK && gives(h2, K[i].seed, seed, NULL), what);
    }

    printf("\n(R) the rules around it\n");
    for (size_t i = 0; i < NK; i += 3) {       /* ML-KEM-512, ML-DSA-44 */
        for (size_t j = 0; j < 64; ++j) seed[j] = (CK_BYTE)(j * 7 + i + 11);
        memcpy(other, seed, 64); other[0] ^= 1;
        const CK_ULONG n = expand(K[i].name, seed, K[i].seed, value, sizeof value);
        CK_ATTRIBUTE st = { CKA_SEED, other, K[i].seed };
        CK_ATTRIBUTE ct[] = { { CKA_TOKEN, &no, 1 }, st };
        CK_OBJECT_HANDLE sealed = 0, hit = 0;
        rv = n ? import(i, value, n, seed, 0, &h) : 0xFFFFUL;
        snprintf(what, sizeof what, "%s: set, or given to a copy: READ_ONLY, and it stays", K[i].name);
        ok(rv == CKR_OK && C_SetAttributeValue(s, h, &st, 1) == CKR_ATTRIBUTE_READ_ONLY
           && C_CopyObject(s, h, ct, 2, &h2) == CKR_ATTRIBUTE_READ_ONLY
           && gives(h, K[i].seed, seed, NULL), what);
        rv = import(i, value, n, seed, 1, &sealed);
        const CK_ULONG c1 = find(seed, K[i].seed, &hit), c0 = find(other, K[i].seed, &h2);
        snprintf(what, sizeof what, "%s: a search finds it, not its sensitive twin (%lu, %lu)", K[i].name, c1, c0);
        ok(rv == CKR_OK && c1 == 1 && hit == h && c0 == 0, what);
        memset(other, 0xA5, sizeof other);
        rv = get(h, CKA_SEED, other, K[i].seed - 1, &l);
        snprintf(what, sizeof what, "%s: a buffer one byte short: TOO_SMALL (0x%lx)", K[i].name, rv);
        ok(rv == CKR_BUFFER_TOO_SMALL && l == NONE && other[0] == 0xA5, what);

        CK_MECHANISM m = { K[i].gen, NULL, 0 };
        CK_ULONG ps = K[i].ps;
        CK_ATTRIBUTE pt[] = { { CKA_TOKEN, &no, 1 }, { CKA_PARAMETER_SET, &ps, sizeof ps },
                              { CKA_SEED, seed, K[i].seed } };
        CK_ATTRIBUTE vt[] = { { CKA_TOKEN, &no, 1 }, { CKA_SEED, seed, K[i].seed } };
        rv = C_GenerateKeyPair(s, &m, pt, 2, vt, 2, &pub, &prv);
        const CK_RV r2 = C_GenerateKeyPair(s, &m, pt, 3, vt, 1, &pub, &prv);
        snprintf(what, sizeof what, "%s: a pair asked with a seed: INCONSISTENT (0x%lx 0x%lx)", K[i].name, rv, r2);
        ok(rv == CKR_TEMPLATE_INCONSISTENT && r2 == rv, what);

        rv = gen(i, 0, 1, 0, &pub, &prv);
        CK_ATTRIBUTE sens = { CKA_SENSITIVE, &yes, 1 };
        snprintf(what, sizeof what, "%s: none on the public key", K[i].name);
        ok(rv == CKR_OK && refused(pub, CKR_ATTRIBUTE_TYPE_INVALID), what);
        snprintf(what, sizeof what, "%s: made sensitive afterwards: SENSITIVE", K[i].name);
        ok(C_SetAttributeValue(s, prv, &sens, 1) == CKR_OK && refused(prv, CKR_ATTRIBUTE_SENSITIVE), what);
    }
    {
        CK_MECHANISM m = { CKM_SLH_DSA_KEY_PAIR_GEN, NULL, 0 };
        CK_ULONG ps = 3;
        CK_ATTRIBUTE pt[] = { { CKA_TOKEN, &no, 1 }, { CKA_PARAMETER_SET, &ps, sizeof ps } };
        CK_ATTRIBUTE vt = { CKA_TOKEN, &no, 1 };
        ok(C_GenerateKeyPair(s, &m, pt, 2, &vt, 1, &pub, &prv) == CKR_OK
           && refused(prv, CKR_ATTRIBUTE_TYPE_INVALID), "an SLH-DSA private key has none");
        ok(refused(kek, CKR_ATTRIBUTE_TYPE_INVALID), "nor has a secret key");
    }

    /* A token key for (T): ML-DSA-65, not sensitive, extractable. */
    rv = gen(4, 0, 1, 1, &pub, &prv);
    ok(rv == CKR_OK && gives(prv, K[4].seed, NULL, NULL), "a token key for strict mode gives its seed here");
    C_Finalize(NULL);
    return 0;
}

static int strict(void) {
    if (!open_user(0)) return 2;
    printf("\n(T) strict mode\n");
    CK_ATTRIBUTE ft[] = { { CKA_CLASS, &c_prv, sizeof c_prv }, { CKA_LABEL, (void *)TOKEN_KEY, strlen(TOKEN_KEY) } };
    CK_OBJECT_HANDLE h = 0;
    CK_ULONG n = 0;
    if (C_FindObjectsInit(s, ft, 2) == CKR_OK) {
        (void)C_FindObjects(s, &h, 1, &n);
        (void)C_FindObjectsFinal(s);
    }
    ok(n == 1 && refused(h, CKR_ATTRIBUTE_SENSITIVE), "the token key withholds it: SENSITIVE");
    C_Finalize(NULL);
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_GenerateKeyPair);
    SYM(C_CreateObject); SYM(C_CopyObject); SYM(C_GetAttributeValue); SYM(C_SetAttributeValue);
    SYM(C_FindObjectsInit); SYM(C_FindObjects); SYM(C_FindObjectsFinal);
    SYM(C_WrapKey); SYM(C_UnwrapKey);

    if (argc > 1 && strcmp(argv[1], "strict") == 0) {
        const int r = strict();
        return r ? r : (fails ? 1 : 0);
    }

    printf("CKA_SEED of ML-KEM and ML-DSA private keys\n\n");
    OSSL_PROVIDER *dflt = OSSL_PROVIDER_load(NULL, "default");
    if (!dflt) { fprintf(stderr, "no default provider\n"); return 2; }
    const int r = permissive();
    if (r) return r;

    /* Strict mode is read once per process, so it is this program again,
     * with FHSM_MODE=strict and the same token directory. */
    const pid_t pid = fork();
    if (pid == 0) {
        setenv("FHSM_MODE", "strict", 1);
        char *const av[] = { argv[0], (char *)"strict", NULL };
        execv("/proc/self/exe", av);
        _exit(3);
    }
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
        ok(0, "the strict-mode run");

    OSSL_PROVIDER_unload(dflt);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
