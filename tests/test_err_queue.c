/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_err_queue.c --- a C_ call leaves nothing on the caller's OpenSSL error
 * queue (2.11.0, freehsm#49).
 *
 * The module runs in the application's process and its OpenSSL calls use the
 * calling thread's error queue. C_DeriveKey reads an ECDH peer key with
 * d2i_PUBKEY before taking it as a bare point; the failed decode left
 * ASN1_R_WRONG_TAG on the queue of a call that returned CKR_OK. libssl read
 * it as its own: after an ECDH handshake on the token, s_client's next
 * SSL_write took SSL_ERROR_SSL and closed the connection (pkcs11-provider's
 * tls test with the provider forced for all operations).
 *
 * This program links libcrypto, as an application does, and looks at the
 * queue after the calls:
 *   (0) after C_Initialize, the token set-up and the login: empty
 *   (1) ECDH with the peer's bare point (04 || X || Y): CKR_OK, empty
 *   (2) ECDH with the point in a DER OCTET STRING: CKR_OK, empty
 *   (3) ECDH with a point not on the curve: refused, and empty
 *   (4) an error the caller raised before the call is still there after it,
 *       and nothing was added on top
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { CK_ULONG kdf; CK_ULONG ulSharedDataLen; void *pSharedData;
                 CK_ULONG ulPublicDataLen; void *pPublicData; } CK_ECDH1_DERIVE_PARAMS;

#define CKR_OK              0UL
#define CKF_RW              6UL
#define CKA_CLASS           0x000UL
#define CKA_KEY_TYPE        0x100UL
#define CKA_DERIVE          0x10CUL
#define CKA_VALUE_LEN       0x161UL
#define CKA_EC_PARAMS       0x180UL
#define CKA_EC_POINT        0x181UL
#define CKO_SECRET_KEY      4UL
#define CKK_GENERIC_SECRET  0x10UL
#define CKM_EC_KEY_PAIR_GEN 0x1040UL
#define CKM_ECDH1_DERIVE    0x1050UL
#define CKD_NULL            0x01UL

#define SO_PIN   "So-Pin-errq"
#define USER_PIN "Us-Pin-errq"

static CK_RV (*C_GenerateKeyPair)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_ATTRIBUTE*,CK_ULONG,
                                  CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*,CK_OBJECT_HANDLE*);
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_DeriveKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,
                            CK_ULONG,CK_OBJECT_HANDLE*);

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-68s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_SESSION_HANDLE s;

/* A P-256 key pair; CKA_EC_POINT (the DER OCTET STRING) into pt / *pl. */
static CK_OBJECT_HANDLE pair(CK_BYTE *pt, CK_ULONG *pl) {
    static const CK_BYTE p256[] = { 0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07 };
    CK_BYTE t = 1;
    CK_ATTRIBUTE pub_t[] = { { CKA_EC_PARAMS, (void *)p256, sizeof p256 }, { CKA_DERIVE, &t, 1 } };
    CK_ATTRIBUTE prv_t[] = { { CKA_DERIVE, &t, 1 } };
    CK_MECHANISM kg = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
    CK_OBJECT_HANDLE pub = 0, prv = 0;
    if (C_GenerateKeyPair(s, &kg, pub_t, 2, prv_t, 1, &pub, &prv) != CKR_OK) return 0;
    CK_ATTRIBUTE q = { CKA_EC_POINT, pt, *pl };
    if (C_GetAttributeValue(s, pub, &q, 1) != CKR_OK) return 0;
    *pl = q.ulValueLen;
    return prv;
}

static CK_RV derive(CK_OBJECT_HANDLE base, CK_BYTE *pt, CK_ULONG pl) {
    CK_ECDH1_DERIVE_PARAMS p = { CKD_NULL, 0, NULL, pl, pt };
    CK_MECHANISM m = { CKM_ECDH1_DERIVE, &p, sizeof p };
    CK_ULONG cls = CKO_SECRET_KEY, kt = CKK_GENERIC_SECRET, vl = 32;
    CK_ATTRIBUTE tmpl[] = { { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &kt, sizeof kt },
                            { CKA_VALUE_LEN, &vl, sizeof vl } };
    CK_OBJECT_HANDLE k = 0;
    return C_DeriveKey(s, &m, base, tmpl, 3, &k);
}

/* The queue's entries, printed, then cleared; returns how many there were. */
static int drain(void) {
    int n = 0;
    unsigned long e;
    char buf[256];
    while ((e = ERR_get_error()) != 0) {
        ERR_error_string_n(e, buf, sizeof buf);
        printf("    left on the queue: %s\n", buf);
        n++;
    }
    return n;
}

int main(void) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    CK_RV (*C_Initialize)(void*);
    CK_RV (*C_InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
    CK_RV (*C_OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
    CK_RV (*C_Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
    CK_RV (*C_Logout)(CK_SESSION_HANDLE);
    CK_RV (*C_InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
    #define SYM(n) *(void**)&n = dlsym(lib, #n); \
                   if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; }
    SYM(C_Initialize) SYM(C_InitToken) SYM(C_OpenSession) SYM(C_Login)
    SYM(C_Logout) SYM(C_InitPIN) SYM(C_GenerateKeyPair) SYM(C_GetAttributeValue)
    SYM(C_DeriveKey)

    printf("The caller's OpenSSL error queue across C_ calls\n\n");
    ERR_clear_error();
    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "errqueue", 8);
    if (C_Initialize(NULL) || C_InitToken(0, (CK_BYTE *)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, 0, (CK_BYTE *)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE *)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)
        || C_Login(s, 1, (CK_BYTE *)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "token setup failed\n"); return 2;
    }
    ok(drain() == 0, "(0) C_Initialize, token set-up, login: queue empty");

    CK_BYTE pa[160], pb[160];
    CK_ULONG la = sizeof pa, lb = sizeof pb;
    CK_OBJECT_HANDLE a = pair(pa, &la);
    CK_OBJECT_HANDLE b = pair(pb, &lb);
    if (!a || !b || lb != 67 || pb[0] != 0x04 || pb[1] != 65) {
        fprintf(stderr, "P-256 key pairs (point %lu bytes)\n", lb); return 2;
    }
    (void)drain();
    char what[112];
    CK_RV rv;

    /* (1) bare point: the DER OCTET STRING without its two-byte header */
    rv = derive(a, pb + 2, 65);
    snprintf(what, sizeof what, "(1) ECDH, bare peer point: CKR_OK (0x%lx), queue empty", rv);
    ok(drain() == 0 && rv == CKR_OK, what);

    /* (2) */
    rv = derive(a, pb, lb);
    snprintf(what, sizeof what, "(2) ECDH, point in an OCTET STRING: CKR_OK (0x%lx), queue empty", rv);
    ok(drain() == 0 && rv == CKR_OK, what);

    /* (3) a point not on the curve: X and Y changed */
    CK_BYTE bad[65];
    memcpy(bad, pb + 2, 65);
    bad[10] ^= 0x01; bad[50] ^= 0x01;
    rv = derive(a, bad, 65);
    snprintf(what, sizeof what, "(3) ECDH, point not on the curve: refused (0x%lx), queue empty", rv);
    ok(drain() == 0 && rv != CKR_OK, what);

    /* (4) */
    ERR_raise(ERR_LIB_USER, 42);
    unsigned long mine = ERR_peek_last_error();
    rv = derive(a, pb + 2, 65);
    unsigned long first = ERR_get_error(), second = ERR_get_error();
    snprintf(what, sizeof what, "(4) the caller's own error kept, nothing added (0x%lx)", rv);
    ok(rv == CKR_OK && first == mine && second == 0, what);
    (void)drain();

    printf("\n%s (%d failure%s)\n", fails ? "FAIL" : "PASS", fails, fails == 1 ? "" : "s");
    return fails ? 1 : 0;
}
