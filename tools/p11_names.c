/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * tools/p11_names.c --- the names of PKCS#11 constants. See p11_names.h.
 *
 *  The CKM table was taken from include/fhsm_pkcs11_mechanisms.h, which
 *  scripts/gen_p11_thunks.py generates; tests/test_p11_names.c checks the two
 *  still agree. The other tables are PKCS#11 v3.2 §4 and §5, by hand.
 * ========================================================================= */
#include "p11_names.h"

#include <stdio.h>
#include <string.h>

struct named { unsigned long v; const char *n; };

static const char *find(const struct named *t, size_t n, unsigned long v) {
    for (size_t i = 0; i < n; i++) if (t[i].v == v) return t[i].n;
    return NULL;
}

/* "CKA_LABEL" or "LABEL", exactly. */
static int parse(const struct named *t, size_t n, const char *prefix, const char *name,
                 unsigned long *out) {
    if (!name) return -1;
    size_t pl = strlen(prefix);
    for (size_t i = 0; i < n; i++) {
        if (strcmp(t[i].n, name) == 0 ||
            (strncmp(t[i].n, prefix, pl) == 0 && strcmp(t[i].n + pl, name) == 0)) {
            *out = t[i].v;
            return 0;
        }
    }
    return -1;
}

#define N(t) (sizeof (t) / sizeof (t)[0])

/* --- mechanisms ----------------------------------------------------------- */

static const struct named CKM[] = {
    { 0x00000000UL, "CKM_RSA_PKCS_KEY_PAIR_GEN" },
    { 0x00000001UL, "CKM_RSA_PKCS" },
    { 0x00000003UL, "CKM_RSA_X_509" },
    { 0x00000006UL, "CKM_SHA1_RSA_PKCS" },
    { 0x00000008UL, "CKM_RIPEMD160_RSA_PKCS" },
    { 0x00000009UL, "CKM_RSA_PKCS_OAEP" },
    { 0x0000000AUL, "CKM_RSA_X9_31_KEY_PAIR_GEN" },
    { 0x0000000BUL, "CKM_RSA_X9_31" },
    { 0x0000000CUL, "CKM_SHA1_RSA_X9_31" },
    { 0x0000000DUL, "CKM_RSA_PKCS_PSS" },
    { 0x0000000EUL, "CKM_SHA1_RSA_PKCS_PSS" },
    { 0x0000000FUL, "CKM_ML_KEM_KEY_PAIR_GEN" },
    { 0x00000010UL, "CKM_DSA_KEY_PAIR_GEN" },
    { 0x00000011UL, "CKM_DSA" },
    { 0x00000012UL, "CKM_DSA_SHA1" },
    { 0x00000013UL, "CKM_DSA_SHA224" },
    { 0x00000014UL, "CKM_DSA_SHA256" },
    { 0x00000015UL, "CKM_DSA_SHA384" },
    { 0x00000016UL, "CKM_DSA_SHA512" },
    { 0x00000017UL, "CKM_ML_KEM" },
    { 0x00000018UL, "CKM_DSA_SHA3_224" },
    { 0x00000019UL, "CKM_DSA_SHA3_256" },
    { 0x0000001AUL, "CKM_DSA_SHA3_384" },
    { 0x0000001BUL, "CKM_DSA_SHA3_512" },
    { 0x0000001CUL, "CKM_ML_DSA_KEY_PAIR_GEN" },
    { 0x0000001DUL, "CKM_ML_DSA" },
    { 0x0000001EUL, "CKM_KMAC128" },
    { 0x0000001FUL, "CKM_HASH_ML_DSA" },
    { 0x00000022UL, "CKM_KMAC256" },
    { 0x00000020UL, "CKM_DH_PKCS_KEY_PAIR_GEN" },
    { 0x00000021UL, "CKM_DH_PKCS_DERIVE" },
    { 0x00000023UL, "CKM_HASH_ML_DSA_SHA224" },
    { 0x00000024UL, "CKM_HASH_ML_DSA_SHA256" },
    { 0x00000025UL, "CKM_HASH_ML_DSA_SHA384" },
    { 0x00000026UL, "CKM_HASH_ML_DSA_SHA512" },
    { 0x00000027UL, "CKM_HASH_ML_DSA_SHA3_224" },
    { 0x00000028UL, "CKM_HASH_ML_DSA_SHA3_256" },
    { 0x00000029UL, "CKM_HASH_ML_DSA_SHA3_384" },
    { 0x0000002AUL, "CKM_HASH_ML_DSA_SHA3_512" },
    { 0x0000002BUL, "CKM_HASH_ML_DSA_SHAKE128" },
    { 0x0000002CUL, "CKM_HASH_ML_DSA_SHAKE256" },
    { 0x0000002DUL, "CKM_SLH_DSA_KEY_PAIR_GEN" },
    { 0x0000002EUL, "CKM_SLH_DSA" },
    { 0x00000030UL, "CKM_X9_42_DH_KEY_PAIR_GEN" },
    { 0x00000031UL, "CKM_X9_42_DH_DERIVE" },
    { 0x00000034UL, "CKM_HASH_SLH_DSA" },
    { 0x00000036UL, "CKM_HASH_SLH_DSA_SHA224" },
    { 0x00000037UL, "CKM_HASH_SLH_DSA_SHA256" },
    { 0x00000038UL, "CKM_HASH_SLH_DSA_SHA384" },
    { 0x00000039UL, "CKM_HASH_SLH_DSA_SHA512" },
    { 0x0000003AUL, "CKM_HASH_SLH_DSA_SHA3_224" },
    { 0x0000003BUL, "CKM_HASH_SLH_DSA_SHA3_256" },
    { 0x0000003CUL, "CKM_HASH_SLH_DSA_SHA3_384" },
    { 0x0000003DUL, "CKM_HASH_SLH_DSA_SHA3_512" },
    { 0x0000003EUL, "CKM_HASH_SLH_DSA_SHAKE128" },
    { 0x0000003FUL, "CKM_HASH_SLH_DSA_SHAKE256" },
    { 0x00000040UL, "CKM_SHA256_RSA_PKCS" },
    { 0x00000041UL, "CKM_SHA384_RSA_PKCS" },
    { 0x00000042UL, "CKM_SHA512_RSA_PKCS" },
    { 0x00000043UL, "CKM_SHA256_RSA_PKCS_PSS" },
    { 0x00000044UL, "CKM_SHA384_RSA_PKCS_PSS" },
    { 0x00000045UL, "CKM_SHA512_RSA_PKCS_PSS" },
    { 0x00000046UL, "CKM_SHA224_RSA_PKCS" },
    { 0x00000047UL, "CKM_SHA224_RSA_PKCS_PSS" },
    { 0x00000048UL, "CKM_SHA512_224" },
    { 0x00000049UL, "CKM_SHA512_224_HMAC" },
    { 0x0000004AUL, "CKM_SHA512_224_HMAC_GENERAL" },
    { 0x0000004BUL, "CKM_SHA512_224_KEY_DERIVATION" },
    { 0x0000004CUL, "CKM_SHA512_256" },
    { 0x0000004DUL, "CKM_SHA512_256_HMAC" },
    { 0x0000004EUL, "CKM_SHA512_256_HMAC_GENERAL" },
    { 0x0000004FUL, "CKM_SHA512_256_KEY_DERIVATION" },
    { 0x00000056UL, "CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE" },
    { 0x00000057UL, "CKM_TLS12_EXTENDED_MASTER_KEY_DERIVE_DH" },
    { 0x00000060UL, "CKM_SHA3_256_RSA_PKCS" },
    { 0x00000061UL, "CKM_SHA3_384_RSA_PKCS" },
    { 0x00000062UL, "CKM_SHA3_512_RSA_PKCS" },
    { 0x00000063UL, "CKM_SHA3_256_RSA_PKCS_PSS" },
    { 0x00000064UL, "CKM_SHA3_384_RSA_PKCS_PSS" },
    { 0x00000065UL, "CKM_SHA3_512_RSA_PKCS_PSS" },
    { 0x00000066UL, "CKM_SHA3_224_RSA_PKCS" },
    { 0x00000067UL, "CKM_SHA3_224_RSA_PKCS_PSS" },
    { 0x00000111UL, "CKM_RC4" },
    { 0x00000120UL, "CKM_DES_KEY_GEN" },
    { 0x00000130UL, "CKM_DES2_KEY_GEN" },
    { 0x00000131UL, "CKM_DES3_KEY_GEN" },
    { 0x00000132UL, "CKM_DES3_ECB" },
    { 0x00000133UL, "CKM_DES3_CBC" },
    { 0x00000134UL, "CKM_DES3_MAC" },
    { 0x00000135UL, "CKM_DES3_MAC_GENERAL" },
    { 0x00000136UL, "CKM_DES3_CBC_PAD" },
    { 0x00000137UL, "CKM_DES3_CMAC_GENERAL" },
    { 0x00000138UL, "CKM_DES3_CMAC" },
    { 0x00000210UL, "CKM_MD5" },
    { 0x00000220UL, "CKM_SHA_1" },
    { 0x00000221UL, "CKM_SHA_1_HMAC" },
    { 0x00000222UL, "CKM_SHA_1_HMAC_GENERAL" },
    { 0x00000240UL, "CKM_RIPEMD160" },
    { 0x00000241UL, "CKM_RIPEMD160_HMAC" },
    { 0x00000242UL, "CKM_RIPEMD160_HMAC_GENERAL" },
    { 0x00000250UL, "CKM_SHA256" },
    { 0x00000251UL, "CKM_SHA256_HMAC" },
    { 0x00000252UL, "CKM_SHA256_HMAC_GENERAL" },
    { 0x00000255UL, "CKM_SHA224" },
    { 0x00000256UL, "CKM_SHA224_HMAC" },
    { 0x00000257UL, "CKM_SHA224_HMAC_GENERAL" },
    { 0x00000260UL, "CKM_SHA384" },
    { 0x00000261UL, "CKM_SHA384_HMAC" },
    { 0x00000262UL, "CKM_SHA384_HMAC_GENERAL" },
    { 0x00000270UL, "CKM_SHA512" },
    { 0x00000271UL, "CKM_SHA512_HMAC" },
    { 0x00000272UL, "CKM_SHA512_HMAC_GENERAL" },
    { 0x000002B0UL, "CKM_SHA3_256" },
    { 0x000002B1UL, "CKM_SHA3_256_HMAC" },
    { 0x000002B2UL, "CKM_SHA3_256_HMAC_GENERAL" },
    { 0x000002B3UL, "CKM_SHA3_256_KEY_GEN" },
    { 0x000002B5UL, "CKM_SHA3_224" },
    { 0x000002B6UL, "CKM_SHA3_224_HMAC" },
    { 0x000002B7UL, "CKM_SHA3_224_HMAC_GENERAL" },
    { 0x000002B8UL, "CKM_SHA3_224_KEY_GEN" },
    { 0x000002C0UL, "CKM_SHA3_384" },
    { 0x000002C1UL, "CKM_SHA3_384_HMAC" },
    { 0x000002C2UL, "CKM_SHA3_384_HMAC_GENERAL" },
    { 0x000002C3UL, "CKM_SHA3_384_KEY_GEN" },
    { 0x000002D0UL, "CKM_SHA3_512" },
    { 0x000002D1UL, "CKM_SHA3_512_HMAC" },
    { 0x000002D2UL, "CKM_SHA3_512_HMAC_GENERAL" },
    { 0x000002D3UL, "CKM_SHA3_512_KEY_GEN" },
    { 0x00000350UL, "CKM_GENERIC_SECRET_KEY_GEN" },
    { 0x00000360UL, "CKM_CONCATENATE_BASE_AND_KEY" },
    { 0x00000362UL, "CKM_CONCATENATE_BASE_AND_DATA" },
    { 0x00000363UL, "CKM_CONCATENATE_DATA_AND_BASE" },
    { 0x00000364UL, "CKM_XOR_BASE_AND_DATA" },
    { 0x00000365UL, "CKM_EXTRACT_KEY_FROM_KEY" },
    { 0x00000392UL, "CKM_SHA1_KEY_DERIVATION" },
    { 0x00000393UL, "CKM_SHA256_KEY_DERIVATION" },
    { 0x00000394UL, "CKM_SHA384_KEY_DERIVATION" },
    { 0x00000395UL, "CKM_SHA512_KEY_DERIVATION" },
    { 0x00000396UL, "CKM_SHA224_KEY_DERIVATION" },
    { 0x00000397UL, "CKM_SHA3_256_KEY_DERIVATION" },
    { 0x00000398UL, "CKM_SHA3_224_KEY_DERIVATION" },
    { 0x00000399UL, "CKM_SHA3_384_KEY_DERIVATION" },
    { 0x0000039AUL, "CKM_SHA3_512_KEY_DERIVATION" },
    { 0x0000039BUL, "CKM_SHAKE_128_KEY_DERIVATION" },
    { 0x0000039CUL, "CKM_SHAKE_256_KEY_DERIVATION" },
    { 0x000003ACUL, "CKM_SP800_108_COUNTER_KDF" },
    { 0x000003ADUL, "CKM_SP800_108_FEEDBACK_KDF" },
    { 0x000003AEUL, "CKM_SP800_108_DOUBLE_PIPELINE_KDF" },
    { 0x000003B0UL, "CKM_PKCS5_PBKD2" },
    { 0x000003D8UL, "CKM_TLS12_MAC" },
    { 0x000003D9UL, "CKM_TLS12_KDF" },
    { 0x000003E0UL, "CKM_TLS12_MASTER_KEY_DERIVE" },
    { 0x000003E1UL, "CKM_TLS12_KEY_AND_MAC_DERIVE" },
    { 0x000003E2UL, "CKM_TLS12_MASTER_KEY_DERIVE_DH" },
    { 0x000003E3UL, "CKM_TLS12_KEY_SAFE_DERIVE" },
    { 0x000003E4UL, "CKM_TLS_MAC" },
    { 0x000003E5UL, "CKM_TLS_KDF" },
    { 0x00000550UL, "CKM_CAMELLIA_KEY_GEN" },
    { 0x00000551UL, "CKM_CAMELLIA_ECB" },
    { 0x00000552UL, "CKM_CAMELLIA_CBC" },
    { 0x00000553UL, "CKM_CAMELLIA_MAC" },
    { 0x00000554UL, "CKM_CAMELLIA_MAC_GENERAL" },
    { 0x00000555UL, "CKM_CAMELLIA_CBC_PAD" },
    { 0x00000556UL, "CKM_CAMELLIA_ECB_ENCRYPT_DATA" },
    { 0x00000557UL, "CKM_CAMELLIA_CBC_ENCRYPT_DATA" },
    { 0x00000558UL, "CKM_CAMELLIA_CTR" },
    { 0x00000560UL, "CKM_ARIA_KEY_GEN" },
    { 0x00000561UL, "CKM_ARIA_ECB" },
    { 0x00000562UL, "CKM_ARIA_CBC" },
    { 0x00000563UL, "CKM_ARIA_MAC" },
    { 0x00000564UL, "CKM_ARIA_MAC_GENERAL" },
    { 0x00000565UL, "CKM_ARIA_CBC_PAD" },
    { 0x00000566UL, "CKM_ARIA_ECB_ENCRYPT_DATA" },
    { 0x00000567UL, "CKM_ARIA_CBC_ENCRYPT_DATA" },
    { 0x00001040UL, "CKM_EC_KEY_PAIR_GEN" },
    { 0x00001041UL, "CKM_ECDSA" },
    { 0x00001042UL, "CKM_ECDSA_SHA1" },
    { 0x00001043UL, "CKM_ECDSA_SHA224" },
    { 0x00001044UL, "CKM_ECDSA_SHA256" },
    { 0x00001045UL, "CKM_ECDSA_SHA384" },
    { 0x00001046UL, "CKM_ECDSA_SHA512" },
    { 0x00001047UL, "CKM_ECDSA_SHA3_224" },
    { 0x00001048UL, "CKM_ECDSA_SHA3_256" },
    { 0x00001049UL, "CKM_ECDSA_SHA3_384" },
    { 0x0000104AUL, "CKM_ECDSA_SHA3_512" },
    { 0x00001050UL, "CKM_ECDH1_DERIVE" },
    { 0x00001051UL, "CKM_ECDH1_COFACTOR_DERIVE" },
    { 0x00001053UL, "CKM_ECDH_AES_KEY_WRAP" },
    { 0x00001054UL, "CKM_RSA_AES_KEY_WRAP" },
    { 0x00001055UL, "CKM_EC_EDWARDS_KEY_PAIR_GEN" },
    { 0x00001056UL, "CKM_EC_MONTGOMERY_KEY_PAIR_GEN" },
    { 0x00001057UL, "CKM_EDDSA" },
    { 0x00001071UL, "CKM_AES_XTS" },
    { 0x00001072UL, "CKM_AES_XTS_KEY_GEN" },
    { 0x00001080UL, "CKM_AES_KEY_GEN" },
    { 0x00001081UL, "CKM_AES_ECB" },
    { 0x00001082UL, "CKM_AES_CBC" },
    { 0x00001083UL, "CKM_AES_MAC" },
    { 0x00001084UL, "CKM_AES_MAC_GENERAL" },
    { 0x00001085UL, "CKM_AES_CBC_PAD" },
    { 0x00001086UL, "CKM_AES_CTR" },
    { 0x00001087UL, "CKM_AES_GCM" },
    { 0x00001088UL, "CKM_AES_CCM" },
    { 0x00001089UL, "CKM_AES_CTS" },
    { 0x0000108AUL, "CKM_AES_CMAC" },
    { 0x0000108BUL, "CKM_AES_CMAC_GENERAL" },
    { 0x0000108EUL, "CKM_AES_GMAC" },
    { 0x00001102UL, "CKM_DES3_ECB_ENCRYPT_DATA" },
    { 0x00001103UL, "CKM_DES3_CBC_ENCRYPT_DATA" },
    { 0x00001104UL, "CKM_AES_ECB_ENCRYPT_DATA" },
    { 0x00001105UL, "CKM_AES_CBC_ENCRYPT_DATA" },
    { 0x00001225UL, "CKM_CHACHA20_KEY_GEN" },
    { 0x00001226UL, "CKM_CHACHA20" },
    { 0x00001227UL, "CKM_POLY1305_KEY_GEN" },
    { 0x00001228UL, "CKM_POLY1305" },
    { 0x0000140BUL, "CKM_EC_KEY_PAIR_GEN_W_EXTRA_BITS" },
    { 0x00002000UL, "CKM_DSA_PARAMETER_GEN" },
    { 0x00002001UL, "CKM_DH_PKCS_PARAMETER_GEN" },
    { 0x00002002UL, "CKM_X9_42_DH_PARAMETER_GEN" },
    { 0x00002104UL, "CKM_AES_OFB" },
    { 0x00002106UL, "CKM_AES_CFB8" },
    { 0x00002107UL, "CKM_AES_CFB128" },
    { 0x00002108UL, "CKM_AES_CFB1" },
    { 0x00002109UL, "CKM_AES_KEY_WRAP" },
    { 0x0000210AUL, "CKM_AES_KEY_WRAP_PAD" },
    { 0x0000210BUL, "CKM_AES_KEY_WRAP_KWP" },
    { 0x00004003UL, "CKM_SHA_1_KEY_GEN" },
    { 0x00004004UL, "CKM_SHA224_KEY_GEN" },
    { 0x00004005UL, "CKM_SHA256_KEY_GEN" },
    { 0x00004006UL, "CKM_SHA384_KEY_GEN" },
    { 0x00004007UL, "CKM_SHA512_KEY_GEN" },
    { 0x00004008UL, "CKM_SHA512_224_KEY_GEN" },
    { 0x00004009UL, "CKM_SHA512_256_KEY_GEN" },
    { 0x0000400CUL, "CKM_BLAKE2B_160" },
    { 0x0000400DUL, "CKM_BLAKE2B_160_HMAC" },
    { 0x0000400EUL, "CKM_BLAKE2B_160_HMAC_GENERAL" },
    { 0x0000400FUL, "CKM_BLAKE2B_160_KEY_DERIVE" },
    { 0x00004010UL, "CKM_BLAKE2B_160_KEY_GEN" },
    { 0x00004011UL, "CKM_BLAKE2B_256" },
    { 0x00004012UL, "CKM_BLAKE2B_256_HMAC" },
    { 0x00004013UL, "CKM_BLAKE2B_256_HMAC_GENERAL" },
    { 0x00004014UL, "CKM_BLAKE2B_256_KEY_DERIVE" },
    { 0x00004015UL, "CKM_BLAKE2B_256_KEY_GEN" },
    { 0x00004016UL, "CKM_BLAKE2B_384" },
    { 0x00004017UL, "CKM_BLAKE2B_384_HMAC" },
    { 0x00004018UL, "CKM_BLAKE2B_384_HMAC_GENERAL" },
    { 0x00004019UL, "CKM_BLAKE2B_384_KEY_DERIVE" },
    { 0x0000401AUL, "CKM_BLAKE2B_384_KEY_GEN" },
    { 0x0000401BUL, "CKM_BLAKE2B_512" },
    { 0x0000401CUL, "CKM_BLAKE2B_512_HMAC" },
    { 0x0000401DUL, "CKM_BLAKE2B_512_HMAC_GENERAL" },
    { 0x0000401EUL, "CKM_BLAKE2B_512_KEY_DERIVE" },
    { 0x0000401FUL, "CKM_BLAKE2B_512_KEY_GEN" },
    { 0x00004021UL, "CKM_CHACHA20_POLY1305" },
    { 0x0000402AUL, "CKM_HKDF_DERIVE" },
    { 0x0000402BUL, "CKM_HKDF_DATA" },
    { 0x0000402CUL, "CKM_HKDF_KEY_GEN" },
    { 0x0000402EUL, "CKM_IKE2_PRF_PLUS_DERIVE" },
    { 0x0000402FUL, "CKM_IKE_PRF_DERIVE" },
    { 0x00004030UL, "CKM_IKE1_PRF_DERIVE" },
    { 0x00004031UL, "CKM_IKE1_EXTENDED_DERIVE" },
    { 0x00004032UL, "CKM_HSS_KEY_PAIR_GEN" },
    { 0x00004033UL, "CKM_HSS" },
    { 0x0000403AUL, "CKM_PUB_KEY_FROM_PRIV_KEY" },
    { 0x80004202UL, "CKM_COMPOSITE_MLDSA65_ED25519" },
};

const char *p11_ckm_name(unsigned long m) { return find(CKM, N(CKM), m); }
int p11_ckm_parse(const char *name, unsigned long *out) { return parse(CKM, N(CKM), "CKM_", name, out); }
const char *p11_ckm_at(size_t i, unsigned long *value) {
    if (i >= N(CKM)) return NULL;
    if (value) *value = CKM[i].v;
    return CKM[i].n;
}

/* --- return values -------------------------------------------------------- */

static const struct named CKR[] = {
    { 0x000UL, "CKR_OK" },                          { 0x001UL, "CKR_CANCEL" },
    { 0x002UL, "CKR_HOST_MEMORY" },                 { 0x003UL, "CKR_SLOT_ID_INVALID" },
    { 0x005UL, "CKR_GENERAL_ERROR" },               { 0x006UL, "CKR_FUNCTION_FAILED" },
    { 0x007UL, "CKR_ARGUMENTS_BAD" },               { 0x008UL, "CKR_NO_EVENT" },
    { 0x009UL, "CKR_NEED_TO_CREATE_THREADS" },      { 0x00AUL, "CKR_CANT_LOCK" },
    { 0x010UL, "CKR_ATTRIBUTE_READ_ONLY" },         { 0x011UL, "CKR_ATTRIBUTE_SENSITIVE" },
    { 0x012UL, "CKR_ATTRIBUTE_TYPE_INVALID" },      { 0x013UL, "CKR_ATTRIBUTE_VALUE_INVALID" },
    { 0x01BUL, "CKR_ACTION_PROHIBITED" },
    { 0x020UL, "CKR_DATA_INVALID" },                { 0x021UL, "CKR_DATA_LEN_RANGE" },
    { 0x030UL, "CKR_DEVICE_ERROR" },                { 0x031UL, "CKR_DEVICE_MEMORY" },
    { 0x032UL, "CKR_DEVICE_REMOVED" },
    { 0x040UL, "CKR_ENCRYPTED_DATA_INVALID" },      { 0x041UL, "CKR_ENCRYPTED_DATA_LEN_RANGE" },
    { 0x042UL, "CKR_AEAD_DECRYPT_FAILED" },
    { 0x050UL, "CKR_FUNCTION_CANCELED" },           { 0x051UL, "CKR_FUNCTION_NOT_PARALLEL" },
    { 0x054UL, "CKR_FUNCTION_NOT_SUPPORTED" },
    { 0x060UL, "CKR_KEY_HANDLE_INVALID" },          { 0x062UL, "CKR_KEY_SIZE_RANGE" },
    { 0x063UL, "CKR_KEY_TYPE_INCONSISTENT" },       { 0x064UL, "CKR_KEY_NOT_NEEDED" },
    { 0x065UL, "CKR_KEY_CHANGED" },                 { 0x066UL, "CKR_KEY_NEEDED" },
    { 0x067UL, "CKR_KEY_INDIGESTIBLE" },            { 0x068UL, "CKR_KEY_FUNCTION_NOT_PERMITTED" },
    { 0x069UL, "CKR_KEY_NOT_WRAPPABLE" },           { 0x06AUL, "CKR_KEY_UNEXTRACTABLE" },
    { 0x070UL, "CKR_MECHANISM_INVALID" },           { 0x071UL, "CKR_MECHANISM_PARAM_INVALID" },
    { 0x082UL, "CKR_OBJECT_HANDLE_INVALID" },
    { 0x090UL, "CKR_OPERATION_ACTIVE" },            { 0x091UL, "CKR_OPERATION_NOT_INITIALIZED" },
    { 0x0A0UL, "CKR_PIN_INCORRECT" },               { 0x0A1UL, "CKR_PIN_INVALID" },
    { 0x0A2UL, "CKR_PIN_LEN_RANGE" },               { 0x0A3UL, "CKR_PIN_EXPIRED" },
    { 0x0A4UL, "CKR_PIN_LOCKED" },
    { 0x0B0UL, "CKR_SESSION_CLOSED" },              { 0x0B1UL, "CKR_SESSION_COUNT" },
    { 0x0B3UL, "CKR_SESSION_HANDLE_INVALID" },      { 0x0B4UL, "CKR_SESSION_PARALLEL_NOT_SUPPORTED" },
    { 0x0B5UL, "CKR_SESSION_READ_ONLY" },           { 0x0B6UL, "CKR_SESSION_EXISTS" },
    { 0x0B7UL, "CKR_SESSION_READ_ONLY_EXISTS" },    { 0x0B8UL, "CKR_SESSION_READ_WRITE_SO_EXISTS" },
    { 0x0C0UL, "CKR_SIGNATURE_INVALID" },           { 0x0C1UL, "CKR_SIGNATURE_LEN_RANGE" },
    { 0x0D0UL, "CKR_TEMPLATE_INCOMPLETE" },         { 0x0D1UL, "CKR_TEMPLATE_INCONSISTENT" },
    { 0x0E0UL, "CKR_TOKEN_NOT_PRESENT" },           { 0x0E1UL, "CKR_TOKEN_NOT_RECOGNIZED" },
    { 0x0E2UL, "CKR_TOKEN_WRITE_PROTECTED" },
    { 0x0F0UL, "CKR_UNWRAPPING_KEY_HANDLE_INVALID" },
    { 0x0F1UL, "CKR_UNWRAPPING_KEY_SIZE_RANGE" },
    { 0x0F2UL, "CKR_UNWRAPPING_KEY_TYPE_INCONSISTENT" },
    { 0x100UL, "CKR_USER_ALREADY_LOGGED_IN" },      { 0x101UL, "CKR_USER_NOT_LOGGED_IN" },
    { 0x102UL, "CKR_USER_PIN_NOT_INITIALIZED" },    { 0x103UL, "CKR_USER_TYPE_INVALID" },
    { 0x104UL, "CKR_USER_ANOTHER_ALREADY_LOGGED_IN" },
    { 0x105UL, "CKR_USER_TOO_MANY_TYPES" },
    { 0x110UL, "CKR_WRAPPED_KEY_INVALID" },         { 0x112UL, "CKR_WRAPPED_KEY_LEN_RANGE" },
    { 0x113UL, "CKR_WRAPPING_KEY_HANDLE_INVALID" }, { 0x114UL, "CKR_WRAPPING_KEY_SIZE_RANGE" },
    { 0x115UL, "CKR_WRAPPING_KEY_TYPE_INCONSISTENT" },
    { 0x120UL, "CKR_RANDOM_SEED_NOT_SUPPORTED" },   { 0x121UL, "CKR_RANDOM_NO_RNG" },
    { 0x130UL, "CKR_DOMAIN_PARAMS_INVALID" },       { 0x140UL, "CKR_CURVE_NOT_SUPPORTED" },
    { 0x150UL, "CKR_BUFFER_TOO_SMALL" },            { 0x160UL, "CKR_SAVED_STATE_INVALID" },
    { 0x170UL, "CKR_INFORMATION_SENSITIVE" },       { 0x180UL, "CKR_STATE_UNSAVEABLE" },
    { 0x190UL, "CKR_CRYPTOKI_NOT_INITIALIZED" },    { 0x191UL, "CKR_CRYPTOKI_ALREADY_INITIALIZED" },
    { 0x1A0UL, "CKR_MUTEX_BAD" },                   { 0x1A1UL, "CKR_MUTEX_NOT_LOCKED" },
    { 0x1B0UL, "CKR_NEW_PIN_MODE" },                { 0x1B1UL, "CKR_NEXT_OTP" },
    { 0x1B5UL, "CKR_EXCEEDED_MAX_ITERATIONS" },     { 0x1B6UL, "CKR_FIPS_SELF_TEST_FAILED" },
    { 0x1B7UL, "CKR_LIBRARY_LOAD_FAILED" },         { 0x1B8UL, "CKR_PIN_TOO_WEAK" },
    { 0x1B9UL, "CKR_PUBLIC_KEY_INVALID" },
    { 0x200UL, "CKR_FUNCTION_REJECTED" },           { 0x201UL, "CKR_TOKEN_RESOURCE_EXCEEDED" },
    { 0x202UL, "CKR_OPERATION_CANCEL_FAILED" },     { 0x203UL, "CKR_KEY_EXHAUSTED" },
    { 0x204UL, "CKR_PENDING" },                     { 0x205UL, "CKR_SESSION_ASYNC_NOT_SUPPORTED" },
    { 0x206UL, "CKR_SEED_RANDOM_REQUIRED" },        { 0x207UL, "CKR_OPERATION_NOT_VALIDATED" },
    { 0x208UL, "CKR_TOKEN_NOT_INITIALIZED" },       { 0x209UL, "CKR_PARAMETER_SET_NOT_SUPPORTED" },
};

const char *p11_ckr_name(unsigned long rv) { return find(CKR, N(CKR), rv); }

/* --- attributes ----------------------------------------------------------- */

static const struct named CKA[] = {
    { 0x000UL, "CKA_CLASS" },               { 0x001UL, "CKA_TOKEN" },
    { 0x002UL, "CKA_PRIVATE" },             { 0x003UL, "CKA_LABEL" },
    { 0x004UL, "CKA_UNIQUE_ID" },           { 0x010UL, "CKA_APPLICATION" },
    { 0x011UL, "CKA_VALUE" },               { 0x012UL, "CKA_OBJECT_ID" },
    { 0x080UL, "CKA_CERTIFICATE_TYPE" },    { 0x081UL, "CKA_ISSUER" },
    { 0x082UL, "CKA_SERIAL_NUMBER" },       { 0x083UL, "CKA_AC_ISSUER" },
    { 0x084UL, "CKA_OWNER" },               { 0x085UL, "CKA_ATTR_TYPES" },
    { 0x086UL, "CKA_TRUSTED" },             { 0x087UL, "CKA_CERTIFICATE_CATEGORY" },
    { 0x088UL, "CKA_JAVA_MIDP_SECURITY_DOMAIN" },
    { 0x089UL, "CKA_URL" },
    { 0x08AUL, "CKA_HASH_OF_SUBJECT_PUBLIC_KEY" },
    { 0x08BUL, "CKA_HASH_OF_ISSUER_PUBLIC_KEY" },
    { 0x08CUL, "CKA_NAME_HASH_ALGORITHM" }, { 0x090UL, "CKA_CHECK_VALUE" },
    { 0x100UL, "CKA_KEY_TYPE" },            { 0x101UL, "CKA_SUBJECT" },
    { 0x102UL, "CKA_ID" },                  { 0x103UL, "CKA_SENSITIVE" },
    { 0x104UL, "CKA_ENCRYPT" },             { 0x105UL, "CKA_DECRYPT" },
    { 0x106UL, "CKA_WRAP" },                { 0x107UL, "CKA_UNWRAP" },
    { 0x108UL, "CKA_SIGN" },                { 0x109UL, "CKA_SIGN_RECOVER" },
    { 0x10AUL, "CKA_VERIFY" },              { 0x10BUL, "CKA_VERIFY_RECOVER" },
    { 0x10CUL, "CKA_DERIVE" },              { 0x110UL, "CKA_START_DATE" },
    { 0x111UL, "CKA_END_DATE" },            { 0x120UL, "CKA_MODULUS" },
    { 0x121UL, "CKA_MODULUS_BITS" },        { 0x122UL, "CKA_PUBLIC_EXPONENT" },
    { 0x123UL, "CKA_PRIVATE_EXPONENT" },    { 0x124UL, "CKA_PRIME_1" },
    { 0x125UL, "CKA_PRIME_2" },             { 0x126UL, "CKA_EXPONENT_1" },
    { 0x127UL, "CKA_EXPONENT_2" },          { 0x128UL, "CKA_COEFFICIENT" },
    { 0x129UL, "CKA_PUBLIC_KEY_INFO" },     { 0x130UL, "CKA_PRIME" },
    { 0x131UL, "CKA_SUBPRIME" },            { 0x132UL, "CKA_BASE" },
    { 0x133UL, "CKA_PRIME_BITS" },          { 0x134UL, "CKA_SUBPRIME_BITS" },
    { 0x160UL, "CKA_VALUE_BITS" },          { 0x161UL, "CKA_VALUE_LEN" },
    { 0x162UL, "CKA_EXTRACTABLE" },         { 0x163UL, "CKA_LOCAL" },
    { 0x164UL, "CKA_NEVER_EXTRACTABLE" },   { 0x165UL, "CKA_ALWAYS_SENSITIVE" },
    { 0x166UL, "CKA_KEY_GEN_MECHANISM" },   { 0x170UL, "CKA_MODIFIABLE" },
    { 0x171UL, "CKA_COPYABLE" },            { 0x172UL, "CKA_DESTROYABLE" },
    { 0x180UL, "CKA_EC_PARAMS" },           { 0x181UL, "CKA_EC_POINT" },
    { 0x202UL, "CKA_ALWAYS_AUTHENTICATE" }, { 0x210UL, "CKA_WRAP_WITH_TRUSTED" },
    { 0x300UL, "CKA_HW_FEATURE_TYPE" },     { 0x301UL, "CKA_RESET_ON_INIT" },
    { 0x302UL, "CKA_HAS_RESET" },           { 0x500UL, "CKA_MECHANISM_TYPE" },
    { 0x601UL, "CKA_PROFILE_ID" },
    { 0x617UL, "CKA_HSS_LEVELS" },          { 0x618UL, "CKA_HSS_LMS_TYPE" },
    { 0x619UL, "CKA_HSS_LMOTS_TYPE" },      { 0x61AUL, "CKA_HSS_LMS_TYPES" },
    { 0x61BUL, "CKA_HSS_LMOTS_TYPES" },     { 0x61CUL, "CKA_HSS_KEYS_REMAINING" },
    { 0x61DUL, "CKA_PARAMETER_SET" },
    { 0x633UL, "CKA_ENCAPSULATE" },         { 0x634UL, "CKA_DECAPSULATE" },
    { 0x637UL, "CKA_SEED" },
    { 0x40000211UL, "CKA_WRAP_TEMPLATE" },  { 0x40000212UL, "CKA_UNWRAP_TEMPLATE" },
    { 0x40000213UL, "CKA_DERIVE_TEMPLATE" },
    { 0x40000600UL, "CKA_ALLOWED_MECHANISMS" },
};

const char *p11_cka_name(unsigned long a) { return find(CKA, N(CKA), a); }
int p11_cka_parse(const char *name, unsigned long *out) { return parse(CKA, N(CKA), "CKA_", name, out); }
const char *p11_cka_at(size_t i, unsigned long *value) {
    if (i >= N(CKA)) return NULL;
    if (value) *value = CKA[i].v;
    return CKA[i].n;
}

/* --- key types, classes, states, users ------------------------------------ */

static const struct named CKK[] = {
    { 0x00UL, "CKK_RSA" },              { 0x01UL, "CKK_DSA" },
    { 0x02UL, "CKK_DH" },               { 0x03UL, "CKK_EC" },
    { 0x04UL, "CKK_X9_42_DH" },         { 0x05UL, "CKK_KEA" },
    { 0x10UL, "CKK_GENERIC_SECRET" },   { 0x11UL, "CKK_RC2" },
    { 0x12UL, "CKK_RC4" },              { 0x13UL, "CKK_DES" },
    { 0x14UL, "CKK_DES2" },             { 0x15UL, "CKK_DES3" },
    { 0x1FUL, "CKK_AES" },              { 0x20UL, "CKK_BLOWFISH" },
    { 0x21UL, "CKK_TWOFISH" },          { 0x22UL, "CKK_SECURID" },
    { 0x23UL, "CKK_HOTP" },             { 0x24UL, "CKK_ACTI" },
    { 0x25UL, "CKK_CAMELLIA" },         { 0x26UL, "CKK_ARIA" },
    { 0x27UL, "CKK_MD5_HMAC" },         { 0x28UL, "CKK_SHA_1_HMAC" },
    { 0x29UL, "CKK_RIPEMD128_HMAC" },   { 0x2AUL, "CKK_RIPEMD160_HMAC" },
    { 0x2BUL, "CKK_SHA256_HMAC" },      { 0x2CUL, "CKK_SHA384_HMAC" },
    { 0x2DUL, "CKK_SHA512_HMAC" },      { 0x2EUL, "CKK_SHA224_HMAC" },
    { 0x2FUL, "CKK_SEED" },             { 0x30UL, "CKK_GOSTR3410" },
    { 0x31UL, "CKK_GOSTR3411" },        { 0x32UL, "CKK_GOST28147" },
    { 0x33UL, "CKK_CHACHA20" },         { 0x34UL, "CKK_POLY1305" },
    { 0x35UL, "CKK_AES_XTS" },          { 0x36UL, "CKK_SHA3_224_HMAC" },
    { 0x37UL, "CKK_SHA3_256_HMAC" },    { 0x38UL, "CKK_SHA3_384_HMAC" },
    { 0x39UL, "CKK_SHA3_512_HMAC" },    { 0x3AUL, "CKK_BLAKE2B_160_HMAC" },
    { 0x3BUL, "CKK_BLAKE2B_256_HMAC" }, { 0x3CUL, "CKK_BLAKE2B_384_HMAC" },
    { 0x3DUL, "CKK_BLAKE2B_512_HMAC" }, { 0x3EUL, "CKK_SALSA20" },
    { 0x3FUL, "CKK_X2RATCHET" },        { 0x40UL, "CKK_EC_EDWARDS" },
    { 0x41UL, "CKK_EC_MONTGOMERY" },    { 0x42UL, "CKK_HKDF" },
    { 0x43UL, "CKK_SHA512_224_HMAC" },  { 0x44UL, "CKK_SHA512_256_HMAC" },
    { 0x45UL, "CKK_SHA512_T_HMAC" },    { 0x46UL, "CKK_HSS" },
    { 0x47UL, "CKK_XMSS" },             { 0x48UL, "CKK_XMSSMT" },
    { 0x49UL, "CKK_ML_KEM" },           { 0x4AUL, "CKK_ML_DSA" },
    { 0x4BUL, "CKK_SLH_DSA" },          { 0x4EUL, "CKK_KMAC" },
    { 0x80004202UL, "CKK_COMPOSITE_MLDSA65_ED25519" },
};
const char *p11_ckk_name(unsigned long k) { return find(CKK, N(CKK), k); }

static const struct named CKO[] = {
    { 0x0UL, "CKO_DATA" },          { 0x1UL, "CKO_CERTIFICATE" },
    { 0x2UL, "CKO_PUBLIC_KEY" },    { 0x3UL, "CKO_PRIVATE_KEY" },
    { 0x4UL, "CKO_SECRET_KEY" },    { 0x5UL, "CKO_HW_FEATURE" },
    { 0x6UL, "CKO_DOMAIN_PARAMETERS" }, { 0x7UL, "CKO_MECHANISM" },
    { 0x8UL, "CKO_OTP_KEY" },       { 0x9UL, "CKO_PROFILE" },
    { 0xAUL, "CKO_VALIDATION" },    { 0xBUL, "CKO_TRUST" },
};
const char *p11_cko_name(unsigned long c) { return find(CKO, N(CKO), c); }

static const struct named CKS[] = {
    { 0UL, "CKS_RO_PUBLIC_SESSION" }, { 1UL, "CKS_RO_USER_FUNCTIONS" },
    { 2UL, "CKS_RW_PUBLIC_SESSION" }, { 3UL, "CKS_RW_USER_FUNCTIONS" },
    { 4UL, "CKS_RW_SO_FUNCTIONS" },
};
const char *p11_cks_name(unsigned long s) { return find(CKS, N(CKS), s); }

static const struct named CKU[] = {
    { 0UL, "CKU_SO" }, { 1UL, "CKU_USER" }, { 2UL, "CKU_CONTEXT_SPECIFIC" },
};
const char *p11_cku_name(unsigned long u) { return find(CKU, N(CKU), u); }

static const struct named CKC[] = {
    { 0UL, "CKC_X_509" }, { 1UL, "CKC_X_509_ATTR_CERT" }, { 2UL, "CKC_WTLS" },
};
const char *p11_ckc_name(unsigned long c) { return find(CKC, N(CKC), c); }

/* Full names only: "CKO_DATA", never "DATA", which several tables share. */
static int parse_full(const struct named *t, size_t n, const char *name, unsigned long *out) {
    for (size_t i = 0; i < n; i++)
        if (strcmp(t[i].n, name) == 0) { *out = t[i].v; return 0; }
    return -1;
}

int p11_const_parse(const char *name, unsigned long *out) {
    if (!name) return -1;
    if (!strncmp(name, "CKO_", 4)) return parse_full(CKO, N(CKO), name, out);
    if (!strncmp(name, "CKK_", 4)) return parse_full(CKK, N(CKK), name, out);
    if (!strncmp(name, "CKC_", 4)) return parse_full(CKC, N(CKC), name, out);
    if (!strncmp(name, "CKM_", 4)) return parse_full(CKM, N(CKM), name, out);
    return -1;
}

/* --- flags ---------------------------------------------------------------- */

static const struct named F_SLOT[] = {
    { 0x1UL, "CKF_TOKEN_PRESENT" }, { 0x2UL, "CKF_REMOVABLE_DEVICE" }, { 0x4UL, "CKF_HW_SLOT" },
};

static const struct named F_TOKEN[] = {
    { 0x00000001UL, "CKF_RNG" },                    { 0x00000002UL, "CKF_WRITE_PROTECTED" },
    { 0x00000004UL, "CKF_LOGIN_REQUIRED" },         { 0x00000008UL, "CKF_USER_PIN_INITIALIZED" },
    { 0x00000020UL, "CKF_RESTORE_KEY_NOT_NEEDED" }, { 0x00000040UL, "CKF_CLOCK_ON_TOKEN" },
    { 0x00000100UL, "CKF_PROTECTED_AUTHENTICATION_PATH" },
    { 0x00000200UL, "CKF_DUAL_CRYPTO_OPERATIONS" }, { 0x00000400UL, "CKF_TOKEN_INITIALIZED" },
    { 0x00000800UL, "CKF_SECONDARY_AUTHENTICATION" },
    { 0x00010000UL, "CKF_USER_PIN_COUNT_LOW" },     { 0x00020000UL, "CKF_USER_PIN_FINAL_TRY" },
    { 0x00040000UL, "CKF_USER_PIN_LOCKED" },        { 0x00080000UL, "CKF_USER_PIN_TO_BE_CHANGED" },
    { 0x00100000UL, "CKF_SO_PIN_COUNT_LOW" },       { 0x00200000UL, "CKF_SO_PIN_FINAL_TRY" },
    { 0x00400000UL, "CKF_SO_PIN_LOCKED" },          { 0x00800000UL, "CKF_SO_PIN_TO_BE_CHANGED" },
    { 0x01000000UL, "CKF_ERROR_STATE" },            { 0x02000000UL, "CKF_SEED_RANDOM_REQUIRED" },
    { 0x04000000UL, "CKF_ASYNC_SESSION_SUPPORTED" },
};

static const struct named F_SESSION[] = {
    { 0x2UL, "CKF_RW_SESSION" }, { 0x4UL, "CKF_SERIAL_SESSION" }, { 0x8UL, "CKF_ASYNC_SESSION" },
};

static const struct named F_MECH[] = {
    { 0x00000001UL, "CKF_HW" },                 { 0x00000002UL, "CKF_MESSAGE_ENCRYPT" },
    { 0x00000004UL, "CKF_MESSAGE_DECRYPT" },    { 0x00000008UL, "CKF_MESSAGE_SIGN" },
    { 0x00000010UL, "CKF_MESSAGE_VERIFY" },     { 0x00000020UL, "CKF_MULTI_MESSAGE" },
    { 0x00000040UL, "CKF_FIND_OBJECTS" },
    { 0x00000100UL, "CKF_ENCRYPT" },            { 0x00000200UL, "CKF_DECRYPT" },
    { 0x00000400UL, "CKF_DIGEST" },             { 0x00000800UL, "CKF_SIGN" },
    { 0x00001000UL, "CKF_SIGN_RECOVER" },       { 0x00002000UL, "CKF_VERIFY" },
    { 0x00004000UL, "CKF_VERIFY_RECOVER" },     { 0x00008000UL, "CKF_GENERATE" },
    { 0x00010000UL, "CKF_GENERATE_KEY_PAIR" },  { 0x00020000UL, "CKF_WRAP" },
    { 0x00040000UL, "CKF_UNWRAP" },             { 0x00080000UL, "CKF_DERIVE" },
    { 0x00100000UL, "CKF_EC_F_P" },             { 0x00200000UL, "CKF_EC_F_2M" },
    { 0x00400000UL, "CKF_EC_ECPARAMETERS" },    { 0x00800000UL, "CKF_EC_OID" },
    { 0x01000000UL, "CKF_EC_UNCOMPRESS" },      { 0x02000000UL, "CKF_EC_COMPRESS" },
    { 0x04000000UL, "CKF_EC_CURVENAME" },       { 0x10000000UL, "CKF_ENCAPSULATE" },
    { 0x20000000UL, "CKF_DECAPSULATE" },        { 0x80000000UL, "CKF_EXTENSION" },
};

char *p11_flags_text(enum p11_flags_kind kind, unsigned long flags, char *out, size_t cap) {
    const struct named *t = NULL;
    size_t n = 0;
    switch (kind) {
    case P11_FLAGS_SLOT:      t = F_SLOT;    n = N(F_SLOT);    break;
    case P11_FLAGS_TOKEN:     t = F_TOKEN;   n = N(F_TOKEN);   break;
    case P11_FLAGS_SESSION:   t = F_SESSION; n = N(F_SESSION); break;
    case P11_FLAGS_MECHANISM: t = F_MECH;    n = N(F_MECH);    break;
    case P11_FLAGS_INFO:      break;
    }
    if (!cap) return out;
    out[0] = '\0';
    if (!flags) { snprintf(out, cap, "none"); return out; }
    size_t used = 0;
    unsigned long left = flags;
    for (size_t i = 0; i < n && used < cap; i++) {
        if (!(flags & t[i].v)) continue;
        int w = snprintf(out + used, cap - used, "%s%s", used ? " | " : "", t[i].n);
        if (w < 0) break;
        used += (size_t)w;
        left &= ~t[i].v;
    }
    if (left && used < cap)
        snprintf(out + used, cap - used, "%s0x%lx", used ? " | " : "", left);
    return out;
}
