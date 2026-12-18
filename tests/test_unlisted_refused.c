/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_unlisted_refused.c --- a mechanism NIST has not approved is refused
 * where the module does not list it (2.11.0).
 *
 * test_advertised_operational.c holds one direction: what the module lists,
 * it accepts. Nothing held the other. The nist-approved-only build, and
 * strict mode since #64, leave the non-approved mechanisms out of
 * C_GetMechanismList, but the table that says so is read by nothing else: no
 * code dereferences fhsm_mechanism_table[].handler, and each entry point
 * refuses a mechanism only where a check was written for it, by hand. A
 * mechanism with no such check is unlisted and runs.
 *
 * This test reads the generated table itself (it links the library objects
 * rather than dlopen-ing the module, whose table is not exported), takes every
 * entry with fips_approved == 0, and calls it through the operation the table
 * gives it:
 *   digest   C_DigestInit
 *   sign     C_SignInit and C_VerifyInit
 *   encrypt  C_EncryptInit and C_DecryptInit
 *   derive   C_DeriveKey
 *   keygen   C_GenerateKey
 *   keypair  C_GenerateKeyPair
 *   wrap     C_WrapKey
 * with a key of the family's type where one can be made under NIST's rules
 * (RSA, P-256, AES) and a generic secret elsewhere. Every call must answer
 * CKR_MECHANISM_INVALID: the answer PKCS#11 gives for a mechanism the token
 * does not support, and the one C_GetMechanismInfo gives for these. Any other
 * answer -- a key-type or parameter error included -- means the entry point
 * looked at something else before asking whether it should run the mechanism
 * at all, and is reported with its code.
 *
 * Run under FHSM_MODE=strict in either build, and under FHSM_MODE=permissive
 * in the nist-approved-only build. Permissive mode in an all-mechanisms build
 * runs these mechanisms by design: the test says so and passes.
 * ======================================================================== */
#include "fhsm_pkcs11_mechanisms.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

extern const int fhsm_build_fips_strict;
extern CK_RV C_Initialize(void *);
extern CK_RV C_Finalize(void *);
extern CK_RV C_InitToken(CK_SLOT_ID, CK_BYTE *, CK_ULONG, CK_BYTE *);
extern CK_RV C_OpenSession(CK_SLOT_ID, CK_FLAGS, void *, void *, CK_SESSION_HANDLE *);
extern CK_RV C_Login(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE *, CK_ULONG);
extern CK_RV C_Logout(CK_SESSION_HANDLE);
extern CK_RV C_InitPIN(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG);
extern CK_RV C_GenerateKey(CK_SESSION_HANDLE, CK_MECHANISM *, CK_ATTRIBUTE *, CK_ULONG,
                           CK_OBJECT_HANDLE *);
extern CK_RV C_GenerateKeyPair(CK_SESSION_HANDLE, CK_MECHANISM *, CK_ATTRIBUTE *, CK_ULONG,
                               CK_ATTRIBUTE *, CK_ULONG, CK_OBJECT_HANDLE *, CK_OBJECT_HANDLE *);
extern CK_RV C_DigestInit(CK_SESSION_HANDLE, CK_MECHANISM *);
extern CK_RV C_SignInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_VerifyInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_EncryptInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_DecryptInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_DeriveKey(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE, CK_ATTRIBUTE *,
                         CK_ULONG, CK_OBJECT_HANDLE *);
extern CK_RV C_WrapKey(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE, CK_OBJECT_HANDLE,
                       CK_BYTE *, CK_ULONG *);

#define R_OK                   0x00UL
#define R_MECHANISM_INVALID    0x70UL
#define F_RW                   6UL
#define A_CLASS                0x000UL
#define A_TOKEN                0x001UL
#define A_KEY_TYPE             0x100UL
#define A_ENCRYPT              0x104UL
#define A_DECRYPT              0x105UL
#define A_WRAP                 0x106UL
#define A_UNWRAP               0x107UL
#define A_SIGN                 0x108UL
#define A_VERIFY               0x10AUL
#define A_DERIVE               0x10CUL
#define A_MODULUS_BITS         0x121UL
#define A_PUBLIC_EXPONENT      0x122UL
#define A_VALUE_LEN            0x161UL
#define A_EXTRACTABLE          0x162UL
#define A_EC_PARAMS            0x180UL
#define O_SECRET_KEY           4UL
#define K_GENERIC_SECRET       0x10UL
#define M_RSA_KPG              0x0000UL
#define M_EC_KPG               0x1040UL
#define M_AES_KEY_GEN          0x1080UL
#define M_GENERIC_SECRET_GEN   0x0350UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static CK_SESSION_HANDLE s;
static CK_BYTE yes = 1, no = 0;
static int fails, calls;

static struct {
    CK_OBJECT_HANDLE rsa_pub, rsa_prv, ec_pub, ec_prv, aes, aes2, secret;
} K;

static int make_keys(void) {
    static CK_BYTE e[] = { 1, 0, 1 };
    static const CK_BYTE p256[] = { 0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07 };
    static CK_ULONG bits = 2048, l16 = 16, l32 = 32;
    static CK_ULONG cls = O_SECRET_KEY, kt = K_GENERIC_SECRET;
    {
        CK_MECHANISM m = { M_RSA_KPG, NULL, 0 };
        CK_ATTRIBUTE pt[] = { { A_TOKEN, &no, 1 }, { A_MODULUS_BITS, &bits, sizeof bits },
                              { A_PUBLIC_EXPONENT, e, 3 }, { A_VERIFY, &yes, 1 },
                              { A_ENCRYPT, &yes, 1 }, { A_WRAP, &yes, 1 } };
        CK_ATTRIBUTE vt[] = { { A_TOKEN, &no, 1 }, { A_SIGN, &yes, 1 },
                              { A_DECRYPT, &yes, 1 }, { A_UNWRAP, &yes, 1 } };
        if (C_GenerateKeyPair(s, &m, pt, 6, vt, 4, &K.rsa_pub, &K.rsa_prv) != R_OK) return 0;
    }
    {
        CK_MECHANISM m = { M_EC_KPG, NULL, 0 };
        CK_ATTRIBUTE pt[] = { { A_TOKEN, &no, 1 }, { A_EC_PARAMS, (void *)p256, sizeof p256 },
                              { A_VERIFY, &yes, 1 }, { A_DERIVE, &yes, 1 },
                              /* Off unless asked on an EC key; without it
                               * C_WrapKey stops at the key's permission
                               * (CKR_KEY_FUNCTION_NOT_PERMITTED) before
                               * the mechanism. */
                              { A_WRAP, &yes, 1 } };
        CK_ATTRIBUTE vt[] = { { A_TOKEN, &no, 1 }, { A_SIGN, &yes, 1 }, { A_DERIVE, &yes, 1 } };
        if (C_GenerateKeyPair(s, &m, pt, 5, vt, 3, &K.ec_pub, &K.ec_prv) != R_OK) return 0;
    }
    {
        CK_MECHANISM m = { M_AES_KEY_GEN, NULL, 0 };
        CK_ATTRIBUTE t[] = { { A_TOKEN, &no, 1 }, { A_VALUE_LEN, &l16, sizeof l16 },
                             { A_ENCRYPT, &yes, 1 }, { A_DECRYPT, &yes, 1 },
                             { A_SIGN, &yes, 1 }, { A_VERIFY, &yes, 1 },
                             { A_WRAP, &yes, 1 }, { A_UNWRAP, &yes, 1 },
                             { A_DERIVE, &yes, 1 }, { A_EXTRACTABLE, &yes, 1 } };
        if (C_GenerateKey(s, &m, t, 10, &K.aes) != R_OK) return 0;
        if (C_GenerateKey(s, &m, t, 10, &K.aes2) != R_OK) return 0;
    }
    {
        CK_MECHANISM m = { M_GENERIC_SECRET_GEN, NULL, 0 };
        CK_ATTRIBUTE t[] = { { A_CLASS, &cls, sizeof cls }, { A_KEY_TYPE, &kt, sizeof kt },
                             { A_TOKEN, &no, 1 }, { A_VALUE_LEN, &l32, sizeof l32 },
                             { A_SIGN, &yes, 1 }, { A_VERIFY, &yes, 1 },
                             { A_ENCRYPT, &yes, 1 }, { A_DECRYPT, &yes, 1 },
                             { A_DERIVE, &yes, 1 }, { A_EXTRACTABLE, &yes, 1 } };
        if (C_GenerateKey(s, &m, t, 10, &K.secret) != R_OK) return 0;
    }
    return 1;
}

/* The key a family's operation would be given. */
static CK_OBJECT_HANDLE key_for(const char *fam, int private_side) {
    if (!strncmp(fam, "RSA", 3)) return private_side ? K.rsa_prv : K.rsa_pub;
    if (!strcmp(fam, "EC") || !strcmp(fam, "DSA") || !strcmp(fam, "Composite-Sig"))
        return private_side ? K.ec_prv : K.ec_pub;
    if (!strcmp(fam, "AES")) return K.aes;
    return K.secret;
}

static void expect(const fhsm_mech_entry_t *e, const char *call, CK_RV rv) {
    calls++;
    if (rv == R_MECHANISM_INVALID) return;
    printf("  0x%08lx %-34s %-18s 0x%lx, not MECHANISM_INVALID   FAIL\n",
           (unsigned long)e->ckm_value, e->name, call, rv);
    fails++;
}

static void probe(const fhsm_mech_entry_t *e) {
    static CK_ULONG cls = O_SECRET_KEY, kt = K_GENERIC_SECRET, l16 = 16, bits = 2048;
    static const CK_BYTE p256[] = { 0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07 };
    CK_MECHANISM m = { (CK_ULONG)e->ckm_value, NULL, 0 };
    const char *op = e->operation ? e->operation : "";
    const char *fam = e->family ? e->family : "";
    CK_OBJECT_HANDLE out = 0, pub = 0, prv = 0;

    if (!strcmp(op, "digest")) {
        expect(e, "C_DigestInit", C_DigestInit(s, &m));
    } else if (!strcmp(op, "sign")) {
        expect(e, "C_SignInit", C_SignInit(s, &m, key_for(fam, 1)));
        expect(e, "C_VerifyInit", C_VerifyInit(s, &m, key_for(fam, 0)));
    } else if (!strcmp(op, "encrypt")) {
        expect(e, "C_EncryptInit", C_EncryptInit(s, &m, key_for(fam, 0)));
        expect(e, "C_DecryptInit", C_DecryptInit(s, &m, key_for(fam, 1)));
    } else if (!strcmp(op, "derive")) {
        CK_ATTRIBUTE t[] = { { A_CLASS, &cls, sizeof cls }, { A_KEY_TYPE, &kt, sizeof kt },
                             { A_TOKEN, &no, 1 }, { A_VALUE_LEN, &l16, sizeof l16 } };
        expect(e, "C_DeriveKey", C_DeriveKey(s, &m, key_for(fam, 1), t, 4, &out));
    } else if (!strcmp(op, "keygen")) {
        CK_ATTRIBUTE t[] = { { A_TOKEN, &no, 1 }, { A_VALUE_LEN, &l16, sizeof l16 } };
        expect(e, "C_GenerateKey", C_GenerateKey(s, &m, t, 2, &out));
    } else if (!strcmp(op, "keypair")) {
        /* Both a modulus length and curve parameters, as
         * test_advertised_operational does: whichever the mechanism wants,
         * it finds. */
        CK_ATTRIBUTE pt[] = { { A_TOKEN, &no, 1 }, { A_MODULUS_BITS, &bits, sizeof bits },
                              { A_EC_PARAMS, (void *)p256, sizeof p256 } };
        CK_ATTRIBUTE vt[] = { { A_TOKEN, &no, 1 } };
        expect(e, "C_GenerateKeyPair", C_GenerateKeyPair(s, &m, pt, 3, vt, 1, &pub, &prv));
    } else if (!strcmp(op, "wrap")) {
        CK_BYTE w[1024]; CK_ULONG wl = sizeof w;
        CK_OBJECT_HANDLE wrapping = !strcmp(fam, "EC") ? K.ec_pub : K.aes2;
        expect(e, "C_WrapKey", C_WrapKey(s, &m, wrapping, K.aes, w, &wl));
    } else {
        printf("  0x%08lx %-34s operation \"%s\" not probed   FAIL\n",
               (unsigned long)e->ckm_value, e->name, op);
        fails++;
    }
}

int main(void) {
    const char *mode = getenv("FHSM_MODE");
    const int strict = mode && (!strcmp(mode, "strict") || !strcmp(mode, "fips"));
    printf("Mechanisms NIST has not approved are refused where they are not listed\n");
    printf("  build %s, mode %s\n\n", fhsm_build_fips_strict ? "nist-approved-only" : "all-mechanisms",
           strict ? "strict" : "permissive");
    if (!strict && !fhsm_build_fips_strict) {
        printf("  permissive mode in the all-mechanisms build runs them: nothing to assert\n\nPASS\n");
        return 0;
    }

    CK_BYTE label[32];
    memset(label, ' ', 32); memcpy(label, "unlisted", 8);
    if (C_Initialize(NULL) != R_OK) { fprintf(stderr, "C_Initialize\n"); return 2; }
    if (C_InitToken(0, (CK_BYTE *)SO_PIN, strlen(SO_PIN), label) != R_OK) { fprintf(stderr, "C_InitToken\n"); return 2; }
    if (C_OpenSession(0, F_RW, NULL, NULL, &s) != R_OK) { fprintf(stderr, "C_OpenSession\n"); return 2; }
    if (C_Login(s, 0, (CK_BYTE *)SO_PIN, strlen(SO_PIN)) != R_OK
        || C_InitPIN(s, (CK_BYTE *)USER_PIN, strlen(USER_PIN)) != R_OK) { fprintf(stderr, "SO\n"); return 2; }
    (void)C_Logout(s);
    if (C_Login(s, 1, (CK_BYTE *)USER_PIN, strlen(USER_PIN)) != R_OK) { fprintf(stderr, "USER\n"); return 2; }
    if (!make_keys()) { fprintf(stderr, "probe keys\n"); return 2; }

    size_t n = 0;
    for (size_t i = 0; i < fhsm_mechanism_count; i++) {
        const fhsm_mech_entry_t *e = &fhsm_mechanism_table[i];
        if (e->fips_approved) continue;
        n++;
        probe(e);
    }

    (void)C_Finalize(NULL);
    printf("\n  %zu non-approved mechanisms, %d calls, %d not refused as unsupported\n",
           n, calls, fails);
    printf("\n%s\n", fails ? "FAIL" : "PASS");
    return fails ? 1 : 0;
}
