/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_p11_mech.c --- mechanism parameters as typed
 * (docs/fhsm-gui-expert-plan.md, stage 3). No module.
 *
 *   (1) each mechanism is put in its family by name
 *   (2) each family's structure is read back field by field, through
 *       structures written here again from the standard, not shared with
 *       tools/p11_mech.c: a layout mistake there shows here
 *   (3) the defaults: the hash in a PSS mechanism's name, its MGF1 and its
 *       length; CKD_NULL; GCM's 128-bit tag; HKDF's salt type
 *   (4) EdDSA and ML-DSA send no parameter when nothing is typed
 *   (5) CCM's data length is the operation's unless typed
 *   (6) raw = ... sends the bytes and nothing else
 *   (7) mistakes are refused, saying which field and which fields there are
 *   (8) the description gives lengths and constants, not the values
 * ========================================================================= */
#include "p11_mech.h"

#include <stdio.h>
#include <string.h>

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

/* PKCS#11 v3.2, §2 and §6, again. */
typedef unsigned long ul;
typedef struct { unsigned char *pIv; ul ulIvLen, ulIvBits; unsigned char *pAAD; ul ulAADLen, ulTagBits; } CK_GCM_PARAMS;
typedef struct { ul ulDataLen; unsigned char *pNonce; ul ulNonceLen; unsigned char *pAAD; ul ulAADLen, ulMACLen; } CK_CCM_PARAMS;
typedef struct { ul ulCounterBits; unsigned char cb[16]; } CK_AES_CTR_PARAMS;
typedef struct { ul hashAlg, mgf, sLen; } CK_RSA_PKCS_PSS_PARAMS;
typedef struct { ul hashAlg, mgf, source; void *pSourceData; ul ulSourceDataLen; } CK_RSA_PKCS_OAEP_PARAMS;
typedef struct { ul kdf, ulSharedDataLen; unsigned char *pSharedData; ul ulPublicDataLen; unsigned char *pPublicData; } CK_ECDH1_DERIVE_PARAMS;
typedef struct { unsigned char phFlag; ul ulContextDataLen; unsigned char *pContextData; } CK_EDDSA_PARAMS;
typedef struct { ul hedgeVariant; unsigned char *pContext; ul ulContextLen; } CK_SIGN_ADDITIONAL_CONTEXT;
typedef struct { unsigned char bExtract, bExpand; ul prfHashMechanism, ulSaltType; void *pSalt; ul ulSaltLen;
                 ul hSaltKey; void *pInfo; ul ulInfoLen; } CK_HKDF_PARAMS;
/* PKCS#11 v3.3 draft. */
typedef struct { ul hKey, ulMacLength; void *pCustomizationString; ul ulCustomizationStringLen; } CK_KMAC_PARAMS;

static struct p11_mech m;
static char err[300];

static int parse(const char *mech, const char *params) {
    p11_mech_free(&m);
    int rc = p11_mech_parse(mech, params, &m, err, sizeof err);
    if (rc) printf("    %s: %s\n", mech, err);
    return rc;
}

static int refused(const char *mech, const char *params, const char *want) {
    p11_mech_free(&m);
    int rc = p11_mech_parse(mech, params, &m, err, sizeof err);
    int good = rc == -1 && m.param == NULL && strstr(err, want) != NULL;
    if (!good) printf("    %s / \"%s\": %s\n", mech, params, rc ? err : "accepted");
    return good;
}

static int family(const char *mech, enum p11_mech_family f) {
    return parse(mech, "raw = 00") == 0 && m.family == f;
}

int main(void) {
    printf("PKCS#11 mechanism parameters\n\n");

    /* (1) */
    ok(family("CKM_AES_GCM", P11_FAM_GCM) && family("CKM_AES_GMAC", P11_FAM_GCM)
       && family("AES_CCM", P11_FAM_CCM) && family("CKM_AES_CTR", P11_FAM_CTR)
       && family("CKM_AES_CBC_PAD", P11_FAM_IV) && family("CKM_AES_CFB128", P11_FAM_IV)
       && family("CKM_AES_KEY_WRAP_PAD", P11_FAM_IV_OPT)
       && family("CKM_CHACHA20_POLY1305", P11_FAM_CHACHA_POLY)
       && family("CKM_SHA384_RSA_PKCS_PSS", P11_FAM_PSS) && family("CKM_RSA_PKCS_OAEP", P11_FAM_OAEP)
       && family("CKM_ECDH1_DERIVE", P11_FAM_ECDH) && family("CKM_EDDSA", P11_FAM_EDDSA)
       && family("CKM_ML_DSA", P11_FAM_SIGN_CTX) && family("CKM_HASH_SLH_DSA_SHA256", P11_FAM_SIGN_CTX)
       && family("CKM_ML_DSA_KEY_PAIR_GEN", P11_FAM_NONE) && family("CKM_HKDF_DERIVE", P11_FAM_HKDF)
       && family("CKM_SHA256_HMAC_GENERAL", P11_FAM_MAC_GENERAL) && family("CKM_SHA256", P11_FAM_NONE)
       && family("CKM_ECDSA", P11_FAM_NONE) && family("0x80001234", P11_FAM_NONE),
       "every mechanism in its family, by name or number");

    /* (2) and (3) */
    ok(parse("CKM_AES_GCM", "iv = cafebabefacedbaddecaf888\naad = \"header\"\ntag_bits = 96") == 0
       && m.param_len == sizeof(CK_GCM_PARAMS), "CK_GCM_PARAMS, the standard's size");
    if (m.param) {
        const CK_GCM_PARAMS *p = m.param;
        ok(p->ulIvLen == 12 && !memcmp(p->pIv, "\xca\xfe\xba\xbe\xfa\xce\xdb\xad\xde\xca\xf8\x88", 12)
           && p->ulIvBits == 96 && p->ulAADLen == 6 && !memcmp(p->pAAD, "header", 6)
           && p->ulTagBits == 96, "  iv, iv_bits from its length, aad, tag_bits");
    }
    ok(parse("CKM_AES_GCM", "iv = 000000000000000000000000") == 0
       && ((const CK_GCM_PARAMS *)m.param)->ulTagBits == 128 && ((const CK_GCM_PARAMS *)m.param)->ulAADLen == 0,
       "  a 128-bit tag and no AAD unless typed");

    ok(parse("CKM_SHA384_RSA_PKCS_PSS", "") == 0 && m.param_len == sizeof(CK_RSA_PKCS_PSS_PARAMS)
       && ((const CK_RSA_PKCS_PSS_PARAMS *)m.param)->hashAlg == 0x260
       && ((const CK_RSA_PKCS_PSS_PARAMS *)m.param)->mgf == 3
       && ((const CK_RSA_PKCS_PSS_PARAMS *)m.param)->sLen == 48,
       "PSS: SHA-384 from the name, CKG_MGF1_SHA384, 48 bytes of salt");
    ok(parse("CKM_RSA_PKCS_PSS", "hash = SHA3_256\nsalt_len = 0") == 0
       && ((const CK_RSA_PKCS_PSS_PARAMS *)m.param)->hashAlg == 0x2B0
       && ((const CK_RSA_PKCS_PSS_PARAMS *)m.param)->mgf == 7
       && ((const CK_RSA_PKCS_PSS_PARAMS *)m.param)->sLen == 0,
       "  a hash typed without CKM_, its MGF1 with it, salt_len 0");
    ok(parse("CKM_SHA1_RSA_PKCS_PSS", "") == 0 && ((const CK_RSA_PKCS_PSS_PARAMS *)m.param)->hashAlg == 0x220
       && ((const CK_RSA_PKCS_PSS_PARAMS *)m.param)->sLen == 20, "  SHA-1 in the name is CKM_SHA_1");

    ok(parse("CKM_RSA_PKCS_OAEP", "label = \"abc\"\nmgf = CKG_MGF1_SHA512\nhash = CKM_SHA512") == 0
       && m.param_len == sizeof(CK_RSA_PKCS_OAEP_PARAMS), "CK_RSA_PKCS_OAEP_PARAMS");
    if (m.param) {
        const CK_RSA_PKCS_OAEP_PARAMS *p = m.param;
        ok(p->hashAlg == 0x270 && p->mgf == 4 && p->source == 1 && p->ulSourceDataLen == 3
           && !memcmp(p->pSourceData, "abc", 3), "  hash, mgf, CKZ_DATA_SPECIFIED, the label");
    }
    ok(parse("CKM_RSA_PKCS_OAEP", "") == 0 && ((const CK_RSA_PKCS_OAEP_PARAMS *)m.param)->hashAlg == 0x250
       && ((const CK_RSA_PKCS_OAEP_PARAMS *)m.param)->pSourceData == NULL,
       "  SHA-256 and no label unless typed");

    ok(parse("CKM_ECDH1_DERIVE", "public = 04 0102\nkdf = CKD_SHA256_KDF\nshared = \"info\"") == 0
       && m.param_len == sizeof(CK_ECDH1_DERIVE_PARAMS), "CK_ECDH1_DERIVE_PARAMS");
    if (m.param) {
        const CK_ECDH1_DERIVE_PARAMS *p = m.param;
        ok(p->kdf == 6 && p->ulPublicDataLen == 3 && !memcmp(p->pPublicData, "\x04\x01\x02", 3)
           && p->ulSharedDataLen == 4 && !memcmp(p->pSharedData, "info", 4),
           "  kdf, the peer's point, the shared data");
    }
    ok(parse("CKM_ECDH1_DERIVE", "public = 04") == 0 && ((const CK_ECDH1_DERIVE_PARAMS *)m.param)->kdf == 1
       && ((const CK_ECDH1_DERIVE_PARAMS *)m.param)->pSharedData == NULL, "  CKD_NULL and no shared data unless typed");

    ok(parse("CKM_AES_CTR", "cb = 000102030405060708090a0b0c0d0e0f\ncounter_bits = 32") == 0
       && m.param_len == sizeof(CK_AES_CTR_PARAMS)
       && ((const CK_AES_CTR_PARAMS *)m.param)->ulCounterBits == 32
       && ((const CK_AES_CTR_PARAMS *)m.param)->cb[15] == 0x0f, "CK_AES_CTR_PARAMS: the block inside the structure");

    ok(parse("CKM_HKDF_DERIVE", "") == 0 && m.param_len == sizeof(CK_HKDF_PARAMS)
       && ((const CK_HKDF_PARAMS *)m.param)->bExtract == 1 && ((const CK_HKDF_PARAMS *)m.param)->bExpand == 1
       && ((const CK_HKDF_PARAMS *)m.param)->prfHashMechanism == 0x250
       && ((const CK_HKDF_PARAMS *)m.param)->ulSaltType == 1, "CK_HKDF_PARAMS: extract and expand, SHA-256, CKF_HKDF_SALT_NULL");
    ok(parse("CKM_HKDF_DERIVE", "salt = 0001\ninfo = \"ctx\"\nexpand = false\nprf = CKM_SHA384") == 0
       && ((const CK_HKDF_PARAMS *)m.param)->ulSaltType == 2 && ((const CK_HKDF_PARAMS *)m.param)->ulSaltLen == 2
       && ((const CK_HKDF_PARAMS *)m.param)->ulInfoLen == 3 && ((const CK_HKDF_PARAMS *)m.param)->bExpand == 0
       && ((const CK_HKDF_PARAMS *)m.param)->prfHashMechanism == 0x260, "  a salt makes it CKF_HKDF_SALT_DATA");
    ok(parse("CKM_HKDF_DATA", "salt_key = 7") == 0 && ((const CK_HKDF_PARAMS *)m.param)->ulSaltType == 4
       && ((const CK_HKDF_PARAMS *)m.param)->hSaltKey == 7, "  a salt key, CKF_HKDF_SALT_KEY");

    ok(parse("CKM_SHA256_HMAC_GENERAL", "length = 16") == 0 && m.param_len == sizeof(ul)
       && *(const ul *)m.param == 16, "CK_MAC_GENERAL_PARAMS");
    ok(parse("CKM_AES_CBC", "iv = 000102030405060708090a0b0c0d0e0f") == 0 && m.param_len == 16
       && ((const unsigned char *)m.param)[15] == 0x0f, "an IV, as itself");
    ok(parse("CKM_AES_KEY_WRAP", "") == 0 && m.param == NULL && m.param_len == 0,
       "key wrap without an IV: no parameter, the default IV");

    /* (4) */
    ok(parse("CKM_EDDSA", "") == 0 && m.param == NULL, "EdDSA, nothing typed: no parameter");
    ok(parse("CKM_EDDSA", "context = \"ctx\"") == 0 && m.param_len == sizeof(CK_EDDSA_PARAMS)
       && ((const CK_EDDSA_PARAMS *)m.param)->phFlag == 0
       && ((const CK_EDDSA_PARAMS *)m.param)->ulContextDataLen == 3, "  a context: CK_EDDSA_PARAMS");
    ok(parse("CKM_ML_DSA", "") == 0 && m.param == NULL, "ML-DSA, nothing typed: no parameter");
    ok(parse("CKM_ML_DSA", "hedge = CKH_DETERMINISTIC_REQUIRED\ncontext = 0102") == 0
       && m.param_len == sizeof(CK_SIGN_ADDITIONAL_CONTEXT)
       && ((const CK_SIGN_ADDITIONAL_CONTEXT *)m.param)->hedgeVariant == 2
       && ((const CK_SIGN_ADDITIONAL_CONTEXT *)m.param)->ulContextLen == 2, "  CK_SIGN_ADDITIONAL_CONTEXT");

    /* (5) */
    ok(parse("CKM_AES_CCM", "nonce = 10111213141516\naad = 0001020304050607\nmac_len = 4") == 0
       && m.param_len == sizeof(CK_CCM_PARAMS), "CK_CCM_PARAMS");
    p11_mech_set_data_len(&m, 4);
    ok(m.param && ((const CK_CCM_PARAMS *)m.param)->ulDataLen == 4 && ((const CK_CCM_PARAMS *)m.param)->ulNonceLen == 7
       && ((const CK_CCM_PARAMS *)m.param)->ulMACLen == 4, "  the data's length, set by the operation");
    ok(parse("CKM_AES_CCM", "nonce = 10111213141516\ndata_len = 9") == 0, "  a typed data_len");
    p11_mech_set_data_len(&m, 4);
    ok(m.param && ((const CK_CCM_PARAMS *)m.param)->ulDataLen == 9, "  stays as typed");

    ok(parse("CKM_KMAC128", "") == 0 && m.param_len == sizeof(CK_KMAC_PARAMS), "CK_KMAC_PARAMS");
    p11_mech_set_key(&m, 7);
    ok(m.param && ((const CK_KMAC_PARAMS *)m.param)->ulMacLength == 32
       && ((const CK_KMAC_PARAMS *)m.param)->pCustomizationString == NULL
       && ((const CK_KMAC_PARAMS *)m.param)->hKey == 7, "  32 bytes, and the key set by the operation");
    ok(parse("CKM_KMAC256", "customization = \"abc\"\nkey = 3") == 0, "  a customization string and a typed key");
    p11_mech_set_key(&m, 7);
    ok(m.param && ((const CK_KMAC_PARAMS *)m.param)->ulMacLength == 64
       && ((const CK_KMAC_PARAMS *)m.param)->ulCustomizationStringLen == 3
       && ((const CK_KMAC_PARAMS *)m.param)->hKey == 3, "  64 bytes, and the key stays as typed");

    /* (6) */
    ok(parse("CKM_AES_GCM", "raw = hex:0102") == 0 && m.raw && m.param_len == 2
       && ((const unsigned char *)m.param)[1] == 2, "raw = ... sends the bytes as they are");
    ok(parse("CKM_SHA256", "raw = \"\"") == 0 && m.param == NULL && m.param_len == 0, "  and nothing as nothing");

    /* (7) */
    ok(refused("CKM_NOPE", "", "not a mechanism")
       && refused("CKM_AES_GCM", "nonce = 00", "\"nonce\" is not a field")
       && refused("CKM_AES_GCM", "nonce = 00", "iv, aad, tag_bits")
       && refused("CKM_AES_GCM", "iv = 00\niv = 01", "twice")
       && refused("CKM_AES_GCM", "iv = 0", "odd number")
       && refused("CKM_AES_GCM", "tag_bits = lots", "neither a number")
       && refused("CKM_AES_CBC", "", "iv is required")
       && refused("CKM_AES_CTR", "cb = 0001", "16")
       && refused("CKM_ECDH1_DERIVE", "kdf = CKD_NULL", "public is required")
       && refused("CKM_SHA256_HMAC_GENERAL", "", "length is required")
       && refused("CKM_HKDF_DERIVE", "salt = 01\nsalt_key = 3", "one or the other")
       && refused("CKM_EDDSA", "ph = maybe", "not true or false")
       && refused("CKM_AES_GCM", "raw = 00\niv = 00", "no other field")
       && refused("CKM_AES_GCM", "iv 00", "line 1: no '='"),
       "every mistake is refused, saying where and why");

    /* (8) */
    char d[300];
    ok(parse("CKM_AES_GCM", "iv = cafebabefacedbaddecaf888\naad = \"header\"") == 0
       && strstr(p11_mech_describe(&m, d, sizeof d), "CK_GCM_PARAMS { iv 12 bytes (96 bits), aad 6 bytes, tag 128 bits }")
       && !strstr(d, "cafe") && !strstr(d, "header"), "the description: lengths, not values");
    ok(parse("CKM_SHA256_RSA_PKCS_PSS", "") == 0
       && strstr(p11_mech_describe(&m, d, sizeof d), "CKM_SHA256, CKG_MGF1_SHA256, salt 32 bytes"),
       "  and constants by name");
    ok(p11_mech_help(0x1087UL) && strstr(p11_mech_help(0x1087UL), "tag_bits"), "the help names the fields");

    p11_mech_free(&m);
    printf("\n%s: %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return fails ? 1 : 0;
}
