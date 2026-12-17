/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 * ========================================================================= */
/* ===========================================================================
 * fhsm_crypto.c --- FIPS-approved cryptographic primitives.
 *
 * Wrappers around OpenSSL 3.x with the FIPS provider explicitly loaded
 * (no fallback to the default provider in approved mode). Each entry
 * point validates parameters, traces the call to the audit log, and
 * zeroizes intermediate state on return.
 *
 * Algorithm self-test (Known Answer Tests, KAT) runs from
 * fhsm_crypto_init() before any service is exposed to callers. The
 * KAT table is in kat/fhsm_kat_vectors.c (CAVP-derived test vectors).
 * ========================================================================= */

#include "fhsm_common.h"
#include "fhsm_crypto.h"
#include "fhsm_integrity.h"
#include "fhsm_drbg.h"
#include "fhsm_apilock.h"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/rand.h>

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/* OpenSSL FIPS provider handle. Loaded on crypto_init, unloaded on
 * crypto_cleanup. The default provider is NOT loaded in approved mode
 * --- this ensures every algorithm fetch goes through the validated
 * FIPS provider only. */
static OSSL_PROVIDER *g_fips_prov = NULL;
static OSSL_PROVIDER *g_base_prov = NULL;  /* needed for encoders only */
static OSSL_PROVIDER *g_default_prov = NULL;  /* dev fallback when FIPS absent */

static pthread_once_t  g_crypto_once = PTHREAD_ONCE_INIT;
static fhsm_rv_t       g_crypto_init_rv = FHSM_RV_FUNCTION_FAILED;

/* KAT results, populated by fhsm_kat_run(). Read by fhsm_kat_results().
 * Cap sized at 64 to leave headroom for the CAVP extended set
 * (SHA-2, SHA-3, AES-CBC/CTR/CMAC, HMAC, RSA, ECDSA, KDF, PQ) as it
 * grows across the FIPS 140-3 §C.B coverage phases.
 * FHSM_KAT_MAX now lives in include/fhsm_crypto.h so the KAT producers
 * can size their identifier storage against it. */
static fhsm_kat_result_t g_kat[FHSM_KAT_MAX];
static size_t            g_kat_count = 0;

/* ---------------------------------------------------------------------------
 * Forward decls --- KAT vectors live in their own translation unit
 * (kat/fhsm_kat_vectors.c) so the evaluator can review them in
 * isolation against the CAVP source ZIP.
 * ----------------------------------------------------------------------- */
/* fhsm_kat_run_all : prototype now in include/fhsm_crypto.h */

/* ---------------------------------------------------------------------------
 * Subsystem lifecycle.
 * ----------------------------------------------------------------------- */
static void crypto_init_once(void) {
    if (fhsm_libctx() == NULL) {
        fprintf(stderr,
            "[freehsm-c] FATAL : could not create OpenSSL library context.\n");
        g_crypto_init_rv = FHSM_RV_HOST_MEMORY;
        fhsm_state_latch_error("OpenSSL library context creation failed");
        return;
    }

    /* FIPS 140-3 §7.10.2 : the integrity self-test runs BEFORE any
     * approved crypto service is exposed, even before the provider
     * load. We use OpenSSL EVP_DigestSign internally, which is
     * already FIPS-conformant via libcrypto's default boot path, so
     * it is safe to invoke at this stage. Failure latches ERROR. */
    if (fhsm_integrity_verify() != FHSM_RV_OK
        && getenv("FHSM_INTEGRITY_ALLOW_UNSIGNED") == NULL) {
        g_crypto_init_rv = FHSM_RV_INTEGRITY_FAILED;
        /* fhsm_state_latch_error already called from inside verify */
        return;
    }

    /* Load the FIPS provider. The provider config (typically
     * /usr/local/ssl/fipsmodule.cnf) MUST list the module's integrity
     * MAC. The OpenSSL FIPS provider runs its own integrity self-test
     * on load --- if that fails, OSSL_PROVIDER_load returns NULL and
     * we latch the module ERROR state.
     *
     * DEV-ONLY shortcut : when the integrity bypass is active, skip
     * the FIPS attempt entirely. Trying to load it from a container
     * with no FIPS config produces noisy ERR-stack pollution and may
     * leave OpenSSL in a state where subsequent EVP fetches still
     * demand the FIPS property even though no provider satisfies it. */
    int dev_mode = (getenv("FHSM_INTEGRITY_ALLOW_UNSIGNED") != NULL);

    if (!dev_mode) {
        g_fips_prov = OSSL_PROVIDER_load(NULL, "fips");
        if (g_fips_prov == NULL) {
            /* Say so, on stderr, with OpenSSL's own reason.
             *
             * This branch was silent until 2026-09-03. A caller saw
             * C_Initialize return CKR_FUNCTION_FAILED and nothing else, while
             * the two failures either side of it in the initialisation
             * sequence -- the audit key and the tokens directory -- each name
             * themselves and say what to check. Cost of the asymmetry, measured
             * once: forty minutes on a host whose fipsmodule.cnf still held the
             * MAC of the pre-upgrade fips.so. OpenSSL knew exactly that, and
             * had put it on an error stack nobody printed.
             *
             * The generic rv is replaced too. Every other failure here sets a
             * specific code -- INTEGRITY_FAILED, FIPS_NOT_APPROVED, KAT_FAILED
             * -- and only this one left the FHSM_RV_FUNCTION_FAILED the
             * variable is initialised to, so the one condition an operator is
             * most likely to hit was the one reported least precisely. */
            fprintf(stderr,
                "[freehsm-c] FATAL : the OpenSSL FIPS provider would not load.\n"
                "  This module is signed, so it requires the provider ; only an\n"
                "  unsigned/dev build (FHSM_INTEGRITY_ALLOW_UNSIGNED) skips it.\n"
                "  Check, in order :\n"
                "    openssl list -providers          fips must be active\n"
                "    OPENSSL_CONF                     currently %s\n"
                "  An OpenSSL upgrade invalidates fipsmodule.cnf : it holds the\n"
                "  MAC of the previous fips.so. See AGD_PRE 3.3.1.\n"
                "  OpenSSL says :\n",
                getenv("OPENSSL_CONF") ? getenv("OPENSSL_CONF")
                                       : "<unset, system default>");
            ERR_print_errors_fp(stderr);
            g_crypto_init_rv = FHSM_RV_PROVIDER_UNAVAILABLE;
            fhsm_state_latch_error("OpenSSL FIPS provider load failed");
            return;
        }
    }

    /* Base provider provides only PEM/DER encoders/decoders --- no
     * primitives. Required to serialize keys to disk.
     * Under the integrity bypass the default provider supersedes both
     * base+fips, so
     * we skip the explicit load (which can fail in minimal containers). */
    /* cppcheck-suppress duplicateCondition ; two consecutive !dev_mode blocks, each loading one provider */
    if (!dev_mode) {
        g_base_prov = OSSL_PROVIDER_load(NULL, "base");
        if (g_base_prov == NULL) {
            if (g_fips_prov) OSSL_PROVIDER_unload(g_fips_prov);
            g_fips_prov = NULL;
            fprintf(stderr,
                "[freehsm-c] FATAL : the OpenSSL base provider would not load.\n"
                "  It supplies the PEM/DER encoders ; without it no key can be\n"
                "  serialised to disk. OpenSSL says :\n");
            ERR_print_errors_fp(stderr);
            g_crypto_init_rv = FHSM_RV_PROVIDER_UNAVAILABLE;
            fhsm_state_latch_error("OpenSSL base provider load failed");
            return;
        }
    }

    /* Force FIPS as the default property --- any EVP_*_fetch with no
     * explicit property goes through the FIPS provider only.
     *
     * DEV-ONLY guard : if the FIPS provider failed to load and the
     * integrity bypass is active, we must NOT enable the FIPS default
     * property : doing so would force every EVP fetch through a
     * provider that does not exist, breaking every primitive (incl.
     * AES-GCM in fhsm_token_init). In that case we fall back to the
     * default provider which is auto-loaded by OpenSSL ; this is
     * STRICTLY a dev path (gated on FHSM_INTEGRITY_ALLOW_UNSIGNED). */
    if (g_fips_prov != NULL) {
        if (EVP_default_properties_enable_fips(NULL, 1) != 1) {
            OSSL_PROVIDER_unload(g_base_prov);
            OSSL_PROVIDER_unload(g_fips_prov);
            g_base_prov = NULL;
            g_fips_prov = NULL;
            g_crypto_init_rv = FHSM_RV_PROVIDER_UNAVAILABLE;
            fhsm_state_latch_error("FIPS default property failed");
            return;
        }
    }
    /* If g_fips_prov is NULL we already fell through with the bypass
     * env var. We must explicitly load the default provider because
     * once any OSSL_PROVIDER_load has run (here, "base"), OpenSSL stops
     * auto-loading "default" on first EVP fetch. Without this, every
     * EVP fetch (AES-GCM included) would return NULL.
     * Note : in this mode the module is NOT FIPS-conformant. */
    if (dev_mode) {
        /* Defensive : if any earlier libcrypto path turned the FIPS
         * default property on, every EVP fetch would still demand a
         * non-existent FIPS provider. Force it off so the default
         * provider can service the fetches. */
        (void)EVP_default_properties_enable_fips(NULL, 0);
        g_default_prov = OSSL_PROVIDER_load(NULL, "default");
        if (g_default_prov == NULL) {
            fprintf(stderr,
                "[freehsm-c] WARNING : OpenSSL default provider failed "
                "to load --- AES-GCM and other primitives will fail.\n");
        } else {
            /* The leading "integrity bypass active" is a stable marker :
             * scripts/run_fips_tests.sh greps for it to prove that no test
             * fell back out of the boundary. Keep the two in step. It names
             * the cause rather than a consequence, because the previous
             * wording ("dev mode active (no FIPS provider)") led a reporter
             * to believe his own OpenSSL was misconfigured when in fact our
             * own harness had set the variable -- see issue #6. */
            fprintf(stderr,
                "[freehsm-c] NOTE : integrity bypass active --- "
                "FHSM_INTEGRITY_ALLOW_UNSIGNED is set, so this\n"
                "  process skipped the integrity check and did not load the "
                "OpenSSL FIPS provider ;\n"
                "  EVP fetches are served by the default provider. This RUN "
                "is not FIPS-conformant.\n"
                "  The binary is unchanged : the same file, run without the "
                "variable, loads the\n"
                "  provider. Unset it to run inside the evaluated "
                "configuration --- or set\n"
                "  FHSM_EVIDENCE=1 if you are running the Wycheproof harness, "
                "which sets the\n"
                "  bypass itself.\n");
        }
    }

    /* Initialise the hardened DRBG layer (multi-source seed +
     * SP 800-90B health tests). Must precede the KAT run because some
     * KATs consume DRBG output. */
    fhsm_rv_t drbg_rv = fhsm_drbg_init();
    if (drbg_rv != FHSM_RV_OK) {
        OSSL_PROVIDER_unload(g_base_prov);
        OSSL_PROVIDER_unload(g_fips_prov);
        g_base_prov = NULL;
        g_fips_prov = NULL;
        g_crypto_init_rv = drbg_rv;
        fhsm_state_latch_error("DRBG init failed");
        return;
    }

    /* Run KAT before declaring init success. Any KAT failure latches
     * the module ERROR state and propagates FHSM_RV_KAT_FAILED.
     *
     * DEV-ONLY BYPASS : when BOTH FHSM_INTEGRITY_ALLOW_UNSIGNED=1 and
     * FHSM_KAT_ALLOW_FAIL=1 are set, we report KAT failures to stderr
     * but continue init so external test harnesses (Wycheproof, fuzz,
     * etc.) can still exercise the module. This is STRICTLY forbidden
     * in any deployment claiming FIPS 140-3 conformance --- both env
     * vars are unset in the AGD_PRE-mandated systemd unit. */
    fhsm_rv_t kat_rv = fhsm_kat_run_all(g_kat, FHSM_KAT_MAX, &g_kat_count);
    if (kat_rv != FHSM_RV_OK) {
        int dev_bypass = (getenv("FHSM_INTEGRITY_ALLOW_UNSIGNED") != NULL)
                      && (getenv("FHSM_KAT_ALLOW_FAIL") != NULL);
        if (!dev_bypass) {
            OSSL_PROVIDER_unload(g_base_prov);
            OSSL_PROVIDER_unload(g_fips_prov);
            g_base_prov = NULL;
            g_fips_prov = NULL;
            g_crypto_init_rv = FHSM_RV_KAT_FAILED;
            fhsm_state_latch_error("KAT failed at module init");
            return;
        }
        /* Dev bypass : list which KATs failed on stderr but do NOT
         * latch ERROR. The KAT report is still readable via
         * fhsm_kat_results() so a harness can inspect it. */
        fprintf(stderr,
            "[freehsm-c] WARNING : FHSM_KAT_ALLOW_FAIL active --- "
            "module exposes services WITHOUT a passing KAT. This is "
            "INVALID for any FIPS 140-3 / CC EAL4+ deployment.\n");
        for (size_t i = 0; i < g_kat_count; i++) {
            if (!g_kat[i].passed) {
                fprintf(stderr, "[freehsm-c]   KAT FAIL : %s / %s\n",
                        g_kat[i].algorithm, g_kat[i].vector_id);
            }
        }
    }

    g_crypto_init_rv = FHSM_RV_OK;
}

fhsm_rv_t fhsm_crypto_init(void) {
    pthread_once(&g_crypto_once, crypto_init_once);
    return g_crypto_init_rv;
}

void fhsm_crypto_finalize(void) {
    /* Providers live as long as the library context (process lifetime) so
     * that repeated C_Initialize / C_Finalize cycles in the same process
     * retain access to the loaded providers (since crypto_init_once runs
     * under pthread_once). Provider unloading is deferred to
     * fhsm_crypto_cleanup(), called when the library context is freed. */
}

void fhsm_crypto_cleanup(void) {
    if (g_base_prov)    { OSSL_PROVIDER_unload(g_base_prov);    g_base_prov    = NULL; }
    if (g_fips_prov)    { OSSL_PROVIDER_unload(g_fips_prov);    g_fips_prov    = NULL; }
    if (g_default_prov) { OSSL_PROVIDER_unload(g_default_prov); g_default_prov = NULL; }
    fhsm_zeroize(g_kat, sizeof(g_kat));
    g_kat_count = 0;
}

/* Exported with default visibility so an external diagnostic harness
 * can read the KAT report after C_Initialize. In a shipping FIPS build
 * this is consumed only by the test harness; in production it is still
 * safe to expose because it only reveals the pass/fail bit and the
 * vector identifier --- no key material. */
__attribute__((visibility("default")))
const fhsm_kat_result_t *fhsm_kat_results(size_t *count) {
    if (count) *count = g_kat_count;
    return g_kat;
}

/* ---------------------------------------------------------------------------
 * DRBG. We use OpenSSL's RAND_bytes after the FIPS provider is loaded,
 * which routes to the FIPS-validated CTR_DRBG-AES-256. The seed source
 * is /dev/urandom (Linux >= 5.6 via getrandom(GRND_RANDOM) under the
 * hood), or the platform-equivalent secure source.
 *
 * FIPS 140-3 §7.10.3.b : continuous random number generator test.
 * We keep the previous 16-byte (128-bit) output block in static memory
 * and compare every new 16-byte block against it. A repeated block
 * indicates a catastrophic DRBG failure (stuck output) and is latched
 * into the module ERROR state. False positives are 1 in 2^128 per call
 * --- effectively impossible. The first call has no prior block, so
 * the test is bypassed for the first 16 bytes only.
 * ----------------------------------------------------------------------- */
/* Thin wrapper : delegate to the hardened DRBG layer which runs
 * multi-source seeding, RCT, APT and CRNGT health tests on every
 * output. See src/fhsm_drbg.c for the full pipeline. */
fhsm_rv_t fhsm_rng_bytes(uint8_t *out, size_t n) {
    return fhsm_drbg_bytes(out, n);
}

fhsm_rv_t fhsm_rng_reseed(fhsm_slice_t personalization) {
    /* RAND_status() returns 1 if the DRBG is seeded and ready,
     * 0 otherwise. Available since OpenSSL 1.1.0 (vs RAND_status()
     * which only appeared in 3.2+ and is not portable). */
    if (RAND_status() == 0) {
        return FHSM_RV_RNG_FAILURE;
    }
    if (personalization.len > 0) {
        /* RAND_add() feeds entropy + personalization. The entropy
         * estimate (3rd arg) is conservatively 0 since the caller may
         * inject any string --- the DRBG must not rely on it. */
        RAND_add(personalization.data, (int)personalization.len, 0.0);
    }
    return FHSM_RV_OK;
}

/* ---------------------------------------------------------------------------
 * AES-256-GCM wrapper.
 * ----------------------------------------------------------------------- */
size_t fhsm_hash_size(fhsm_hash_t h) {
    switch (h) {
        case FHSM_HASH_SHA256: case FHSM_HASH_SHA3_256: case FHSM_HASH_SHA512_256: return 32;
        case FHSM_HASH_SHA384: case FHSM_HASH_SHA3_384: return 48;
        case FHSM_HASH_SHA512: case FHSM_HASH_SHA3_512: return 64;
        case FHSM_HASH_BLAKE2B_160: return 20;
        case FHSM_HASH_BLAKE2B_256: return 32;
        case FHSM_HASH_BLAKE2B_384: return 48;
        case FHSM_HASH_BLAKE2B_512: return 64;
        case FHSM_HASH_SHA224: case FHSM_HASH_SHA512_224: case FHSM_HASH_SHA3_224: return 28;
        case FHSM_HASH_SHA1: case FHSM_HASH_RIPEMD160: return 20;
        case FHSM_HASH_MD5:  return 16;
        default: return 0;
    }
}

static const char *hash_name(fhsm_hash_t h) {
    switch (h) {
        case FHSM_HASH_SHA256:   return "SHA2-256";
        case FHSM_HASH_SHA384:   return "SHA2-384";
        case FHSM_HASH_SHA512:   return "SHA2-512";
        case FHSM_HASH_SHA3_224: return "SHA3-224";
        case FHSM_HASH_SHA3_256: return "SHA3-256";
        case FHSM_HASH_SHA3_384: return "SHA3-384";
        case FHSM_HASH_SHA3_512: return "SHA3-512";
        case FHSM_HASH_SHA224:     return "SHA2-224";
        case FHSM_HASH_SHA512_224: return "SHA512-224";
        case FHSM_HASH_SHA512_256: return "SHA512-256";
        case FHSM_HASH_SHA1:     return "SHA1";
        case FHSM_HASH_MD5:      return "MD5";
        case FHSM_HASH_RIPEMD160: return "RIPEMD160";
        case FHSM_HASH_BLAKE2B_160: case FHSM_HASH_BLAKE2B_256:
        case FHSM_HASH_BLAKE2B_384: case FHSM_HASH_BLAKE2B_512: return "BLAKE2B-512";
        default:                 return NULL;
    }
}

/* Public face of hash_name(). One table, several callers. */
const char *fhsm_hash_openssl_name(fhsm_hash_t h) { return hash_name(h); }

int fhsm_hash_is_blake2b(fhsm_hash_t h) {
    return h == FHSM_HASH_BLAKE2B_160 || h == FHSM_HASH_BLAKE2B_256
        || h == FHSM_HASH_BLAKE2B_384 || h == FHSM_HASH_BLAKE2B_512;
}

int fhsm_md_init(EVP_MD_CTX *ctx, fhsm_hash_t h) {
    const char *name = hash_name(h);
    if (!ctx || !name) return 0;
    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
    if (!md) return 0;
    size_t sz = fhsm_hash_size(h);
    OSSL_PARAM p[2] = { OSSL_PARAM_construct_size_t("size", &sz), OSSL_PARAM_construct_end() };
    int ok = EVP_DigestInit_ex2(ctx, md, fhsm_hash_is_blake2b(h) ? p : NULL) == 1;
    EVP_MD_free(md);
    return ok;
}

int fhsm_md_final(EVP_MD_CTX *ctx, fhsm_hash_t h, uint8_t *out, size_t *out_len) {
    uint8_t buf[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    const size_t sz = fhsm_hash_size(h);
    int ok = sz > 0 && EVP_DigestFinal_ex(ctx, buf, &n) == 1 && (size_t)n >= sz;
    if (ok) { memcpy(out, buf, sz); *out_len = sz; }
    OPENSSL_cleanse(buf, sizeof buf);
    return ok;
}

int fhsm_blake2b_available(void) {
    static const uint8_t none = 0;
    uint8_t a[64], b[64];
    size_t al = 0, bl = 0;
    ERR_set_mark();
    EVP_MD_CTX *c1 = EVP_MD_CTX_new(), *c2 = EVP_MD_CTX_new();
    int ok = c1 && c2
          && fhsm_md_init(c1, FHSM_HASH_BLAKE2B_160) && EVP_DigestUpdate(c1, &none, 0) == 1
          && fhsm_md_final(c1, FHSM_HASH_BLAKE2B_160, a, &al)
          && fhsm_md_init(c2, FHSM_HASH_BLAKE2B_512) && EVP_DigestUpdate(c2, &none, 0) == 1
          && fhsm_md_final(c2, FHSM_HASH_BLAKE2B_512, b, &bl)
          && al == 20 && memcmp(a, b, 20) != 0;
    EVP_MD_CTX_free(c1);
    EVP_MD_CTX_free(c2);
    ERR_pop_to_mark();
    return ok;
}

/* K0 of RFC 2104 for a BLAKE2b key: the key, or its digest when longer
 * than the 128-byte block, padded with zeros to the block. */
static int b2_k0(fhsm_hash_t alg, fhsm_slice_t key, uint8_t k0[128]) {
    memset(k0, 0, 128);
    if (key.len <= 128) {
        if (key.len) memcpy(k0, key.data, key.len);
        return 1;
    }
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    size_t l = 0;
    int ok = c && fhsm_md_init(c, alg) && EVP_DigestUpdate(c, key.data, key.len) == 1
          && fhsm_md_final(c, alg, k0, &l);
    EVP_MD_CTX_free(c);
    return ok;
}

fhsm_rv_t fhsm_hmac_b2_begin(fhsm_hash_t alg, fhsm_slice_t key, EVP_MD_CTX **inner) {
    if (!fhsm_hash_is_blake2b(alg) || !inner) return FHSM_RV_ARGUMENTS_BAD;
    uint8_t k0[128], pad[128];
    if (!b2_k0(alg, key, k0)) { OPENSSL_cleanse(k0, sizeof k0); return FHSM_RV_FUNCTION_FAILED; }
    for (size_t i = 0; i < 128; i++) pad[i] = (uint8_t)(k0[i] ^ 0x36);
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c && fhsm_md_init(c, alg) && EVP_DigestUpdate(c, pad, 128) == 1;
    OPENSSL_cleanse(k0, sizeof k0);
    OPENSSL_cleanse(pad, sizeof pad);
    if (!ok) { EVP_MD_CTX_free(c); return FHSM_RV_FUNCTION_FAILED; }
    *inner = c;
    return FHSM_RV_OK;
}

fhsm_rv_t fhsm_hmac_b2_end(fhsm_hash_t alg, fhsm_slice_t key, EVP_MD_CTX *inner,
                           uint8_t *mac, size_t *mac_len) {
    const size_t sz = fhsm_hash_size(alg);
    if (!fhsm_hash_is_blake2b(alg) || !inner || *mac_len < sz) return FHSM_RV_ARGUMENTS_BAD;
    uint8_t k0[128], pad[128], ih[64];
    size_t ihl = 0, ol = 0;
    int ok = fhsm_md_final(inner, alg, ih, &ihl) && b2_k0(alg, key, k0);
    if (ok) for (size_t i = 0; i < 128; i++) pad[i] = (uint8_t)(k0[i] ^ 0x5c);
    EVP_MD_CTX *c = ok ? EVP_MD_CTX_new() : NULL;
    ok = ok && c && fhsm_md_init(c, alg) && EVP_DigestUpdate(c, pad, 128) == 1
            && EVP_DigestUpdate(c, ih, ihl) == 1 && fhsm_md_final(c, alg, mac, &ol);
    EVP_MD_CTX_free(c);
    OPENSSL_cleanse(k0, sizeof k0);
    OPENSSL_cleanse(pad, sizeof pad);
    OPENSSL_cleanse(ih, sizeof ih);
    if (!ok) return FHSM_RV_FUNCTION_FAILED;
    *mac_len = ol;
    return FHSM_RV_OK;
}

fhsm_rv_t fhsm_aes_gcm_encrypt(fhsm_slice_t key,
                                fhsm_slice_t iv,
                                fhsm_slice_t aad,
                                fhsm_slice_t plaintext,
                                uint8_t      *ciphertext,
                                size_t       *ciphertext_len,
                                uint8_t       tag[16]) {
    if (fhsm_state_get() == FHSM_STATE_ERROR) return FHSM_RV_FUNCTION_FAILED;
    if (key.len != 16 && key.len != 24 && key.len != 32) return FHSM_RV_KEY_SIZE_RANGE;
    if (iv.len != 12) return FHSM_RV_ARGUMENTS_BAD;
    if (ciphertext_len == NULL || tag == NULL) return FHSM_RV_ARGUMENTS_BAD;
    if (*ciphertext_len < plaintext.len) return FHSM_RV_ARGUMENTS_BAD;

    fhsm_rv_t rv = FHSM_RV_FUNCTION_FAILED;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return FHSM_RV_HOST_MEMORY;

    const EVP_CIPHER *cipher = NULL;
    switch (key.len) {
        case 16: cipher = EVP_aes_128_gcm(); break;
        case 24: cipher = EVP_aes_192_gcm(); break;
        case 32: cipher = EVP_aes_256_gcm(); break;
    }

    if (EVP_EncryptInit_ex2(ctx, cipher, key.data, iv.data, NULL) != 1) goto out;

    int outl = 0;
    if (aad.len > 0) {
        if (EVP_EncryptUpdate(ctx, NULL, &outl, aad.data, (int)aad.len) != 1) goto out;
    }
    if (EVP_EncryptUpdate(ctx, ciphertext, &outl, plaintext.data, (int)plaintext.len) != 1) goto out;
    size_t produced = (size_t)outl;
    if (EVP_EncryptFinal_ex(ctx, ciphertext + produced, &outl) != 1) goto out;
    produced += (size_t)outl;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) goto out;

    *ciphertext_len = produced;
    rv = FHSM_RV_OK;

out:
    EVP_CIPHER_CTX_free(ctx);
    return rv;
}

fhsm_rv_t fhsm_aes_gcm_decrypt(fhsm_slice_t key,
                                fhsm_slice_t iv,
                                fhsm_slice_t aad,
                                fhsm_slice_t ciphertext,
                                const uint8_t tag[16],
                                uint8_t      *plaintext,
                                size_t       *plaintext_len) {
    if (fhsm_state_get() == FHSM_STATE_ERROR) return FHSM_RV_FUNCTION_FAILED;
    if (key.len != 16 && key.len != 24 && key.len != 32) return FHSM_RV_KEY_SIZE_RANGE;
    if (iv.len != 12) return FHSM_RV_ARGUMENTS_BAD;
    if (plaintext_len == NULL || tag == NULL) return FHSM_RV_ARGUMENTS_BAD;
    if (*plaintext_len < ciphertext.len) return FHSM_RV_ARGUMENTS_BAD;

    fhsm_rv_t rv = FHSM_RV_FUNCTION_FAILED;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return FHSM_RV_HOST_MEMORY;

    const EVP_CIPHER *cipher = NULL;
    switch (key.len) {
        case 16: cipher = EVP_aes_128_gcm(); break;
        case 24: cipher = EVP_aes_192_gcm(); break;
        case 32: cipher = EVP_aes_256_gcm(); break;
    }

    if (EVP_DecryptInit_ex2(ctx, cipher, key.data, iv.data, NULL) != 1) goto out;

    int outl = 0;
    if (aad.len > 0) {
        if (EVP_DecryptUpdate(ctx, NULL, &outl, aad.data, (int)aad.len) != 1) goto out;
    }
    if (EVP_DecryptUpdate(ctx, plaintext, &outl, ciphertext.data, (int)ciphertext.len) != 1) goto out;
    size_t produced = (size_t)outl;

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void*)tag) != 1) goto out;
    if (EVP_DecryptFinal_ex(ctx, plaintext + produced, &outl) != 1) {
        /* Tag mismatch --- per FIPS 140-3 §7.10.4 we MUST zeroize the
         * (potentially partial) plaintext before returning. */
        fhsm_zeroize(plaintext, *plaintext_len);
        rv = FHSM_RV_ENCRYPTED_DATA_INVALID;
        goto out;
    }
    produced += (size_t)outl;
    *plaintext_len = produced;
    rv = FHSM_RV_OK;

out:
    EVP_CIPHER_CTX_free(ctx);
    return rv;
}

/* ---------------------------------------------------------------------------
 * HMAC and hash.
 * ----------------------------------------------------------------------- */
fhsm_rv_t fhsm_hash_oneshot(fhsm_hash_t alg, fhsm_slice_t data,
                             uint8_t *out, size_t *out_len) {
    if (fhsm_state_get() == FHSM_STATE_ERROR) return FHSM_RV_FUNCTION_FAILED;
    const char *name = hash_name(alg);
    if (!name || out == NULL || out_len == NULL) return FHSM_RV_ARGUMENTS_BAD;
    size_t expected = fhsm_hash_size(alg);
    if (*out_len < expected) return FHSM_RV_ARGUMENTS_BAD;

    EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
    if (!md) return FHSM_RV_MECHANISM_INVALID;
    EVP_MD_free(md);

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    fhsm_rv_t rv = FHSM_RV_FUNCTION_FAILED;
    if (!ctx) return FHSM_RV_HOST_MEMORY;

    /* Through fhsm_md_init / fhsm_md_final: BLAKE2b's size parameter, and an
     * output written through a buffer of the largest digest. */
    size_t n = 0;
    if (fhsm_md_init(ctx, alg) &&
        EVP_DigestUpdate(ctx, data.data, data.len) == 1 &&
        fhsm_md_final(ctx, alg, out, &n)) {
        *out_len = n;
        rv = FHSM_RV_OK;
    }

    EVP_MD_CTX_free(ctx);
    return rv;
}

static fhsm_rv_t hmac_impl(fhsm_hash_t alg, fhsm_slice_t key, fhsm_slice_t data,
                           uint8_t *mac, size_t *mac_len);

fhsm_rv_t fhsm_hmac(fhsm_hash_t alg, fhsm_slice_t key, fhsm_slice_t data,
                     uint8_t *mac, size_t *mac_len) {
    if (fhsm_state_get() == FHSM_STATE_ERROR) return FHSM_RV_FUNCTION_FAILED;
    return hmac_impl(alg, key, data, mac, mac_len);
}

/* The audit chain's HMAC, which the error state does not stop.
 *
 * fhsm_audit_event chained each line with fhsm_hmac, which refuses once the
 * module is in its error state. fhsm_state_latch_error sets that state and
 * then writes the state_transition line saying why -- whose HMAC was
 * therefore refused, so the line was dropped. No entry into the error state
 * was ever recorded, whatever its cause (a DRBG alarm, a failed pairwise
 * test, a failed audit barrier), nor anything after it, C_Finalize's
 * module_finalize included; docs/AGD_OPE.md told the operator to read that
 * line for the reason. Found by tests/test_pairwise_error.c, 2026-12-17.
 *
 * Recording the error is the one thing the module should still do in that
 * state. The audit HMAC is not a service: its key never leaves the module,
 * its output is the log's integrity, and the primitive passed its known-answer
 * test at start-up -- a failed self-test stops C_Initialize before the log is
 * open, so this never runs on a primitive that failed one. SHA-256 only, as
 * the chain uses. */
fhsm_rv_t fhsm_audit_hmac(fhsm_slice_t key, fhsm_slice_t data,
                          uint8_t *mac, size_t *mac_len) {
    return hmac_impl(FHSM_HASH_SHA256, key, data, mac, mac_len);
}

static fhsm_rv_t hmac_impl(fhsm_hash_t alg, fhsm_slice_t key, fhsm_slice_t data,
                           uint8_t *mac, size_t *mac_len) {
    const char *name = hash_name(alg);
    if (!name) return FHSM_RV_ARGUMENTS_BAD;
    size_t expected = fhsm_hash_size(alg);
    if (*mac_len < expected) return FHSM_RV_ARGUMENTS_BAD;

    /* HMAC over BLAKE2b: RFC 2104 by hand, since OpenSSL's HMAC cannot set
     * the digest's size parameter (2.8.0). */
    if (fhsm_hash_is_blake2b(alg)) {
        EVP_MD_CTX *inner = NULL;
        fhsm_rv_t brv = fhsm_hmac_b2_begin(alg, key, &inner);
        if (brv == FHSM_RV_OK && data.len && EVP_DigestUpdate(inner, data.data, data.len) != 1)
            brv = FHSM_RV_FUNCTION_FAILED;
        if (brv == FHSM_RV_OK) brv = fhsm_hmac_b2_end(alg, key, inner, mac, mac_len);
        EVP_MD_CTX_free(inner);
        return brv;
    }

    /* Use the modern EVP_MAC interface (HMAC via EVP_MAC_fetch). The
     * legacy HMAC_* API is deprecated in OpenSSL 3.x and not part of
     * the FIPS provider's approved interface in some builds. */
    EVP_MAC *mac_alg = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!mac_alg) return FHSM_RV_MECHANISM_INVALID;
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac_alg);
    if (!ctx) { EVP_MAC_free(mac_alg); return FHSM_RV_HOST_MEMORY; }

    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_utf8_string("digest", (char*)name, 0),
        OSSL_PARAM_construct_end()
    };

    fhsm_rv_t rv = FHSM_RV_FUNCTION_FAILED;
    size_t out_n = 0;
    if (EVP_MAC_init(ctx, key.data, key.len, params) == 1 &&
        EVP_MAC_update(ctx, data.data, data.len) == 1 &&
        EVP_MAC_final(ctx, mac, &out_n, *mac_len) == 1) {
        *mac_len = out_n;
        rv = FHSM_RV_OK;
    }

    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac_alg);
    return rv;
}

/* ---------------------------------------------------------------------------
 * PBKDF2 --- NIST SP 800-132 with minimum 200_000 iterations.
 * ----------------------------------------------------------------------- */
fhsm_rv_t fhsm_pbkdf2(fhsm_hash_t alg, fhsm_slice_t password, fhsm_slice_t salt,
                       uint32_t iterations, uint8_t *out, size_t out_len) {
    if (fhsm_state_get() == FHSM_STATE_ERROR) return FHSM_RV_FUNCTION_FAILED;
    /* SP 800-132 §5.2 sets the minimum iteration count at 1,000 and says to
     * choose as large a value as the application can bear.
     *
     * This refused anything under 200,000, which is the value the module
     * chooses for its own token key-encryption key -- a caller's choice
     * written into the primitive. The effect was that CKM_PKCS5_PBKD2 could
     * never open a real PKCS#12 file: those are produced with 2,048 or
     * 10,000 iterations by the tools that write them, and the module would
     * have refused every one while advertising the mechanism.
     *
     * The policy now sits where policy belongs, with each caller.
     * fhsm_token.c passes 200,000 explicitly and is unchanged, so the
     * module is exactly as strict about its own key material as before, and
     * no longer strict about a file someone hands it. */
    if (iterations < 1000) return FHSM_RV_FIPS_NOT_APPROVED;
    /* PBKDF2 produces whatever length is asked for -- RFC 2898 bounds it at
     * (2^32 - 1) * hLen, which is to say not at all in practice. 64 was the
     * size of one hash output, a number that belongs to the other functions
     * in this file and not to this one. */
    if (out_len == 0 || out_len > FHSM_PBKDF2_MAX_OUT) return FHSM_RV_ARGUMENTS_BAD;
    const char *name = hash_name(alg);
    if (!name) return FHSM_RV_ARGUMENTS_BAD;

    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "PBKDF2", NULL);
    if (!kdf) return FHSM_RV_MECHANISM_INVALID;
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    if (!ctx) { EVP_KDF_free(kdf); return FHSM_RV_HOST_MEMORY; }

    /* OSSL_KDF_PARAM_PKCS5 = 1 turns off the limits OpenSSL's PBKDF2 applies
     * on its own: a salt of at least 128 bits, at least 1,000 iterations, and
     * a minimum password length.
     *
     * Those are the SP 800-132 recommendations, and they are right for new
     * key material. They are also not what exists: a PKCS#12 file is written
     * with an 8-byte salt, and refusing it means the module cannot open the
     * files it was asked to open. With the limits left on, every PBES2 vector
     * failed inside OpenSSL with no way to tell a policy refusal from a
     * malfunction -- the module reported CKR_FUNCTION_FAILED either way.
     *
     * So the policy moves here, where it can be stated: this function refuses
     * fewer than 1,000 iterations above, and lets the caller choose the salt.
     * The token's own key-encryption key passes 200,000 iterations and a
     * 16-byte salt, and is unaffected by any of this. */
    int pkcs5_relax = 1;
    OSSL_PARAM params[6];
    int p = 0;
    params[p++] = OSSL_PARAM_construct_utf8_string("digest", (char*)name, 0);
    params[p++] = OSSL_PARAM_construct_octet_string("pass",
                    (void*)password.data, password.len);
    params[p++] = OSSL_PARAM_construct_octet_string("salt",
                    (void*)salt.data, salt.len);
    params[p++] = OSSL_PARAM_construct_uint32("iter", &iterations);
    params[p++] = OSSL_PARAM_construct_int("pkcs5", &pkcs5_relax);
    params[p]   = OSSL_PARAM_construct_end();

    fhsm_rv_t rv = (EVP_KDF_derive(ctx, out, out_len, params) == 1)
                    ? FHSM_RV_OK : FHSM_RV_FUNCTION_FAILED;

    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return rv;
}
