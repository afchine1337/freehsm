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
 * fhsm_drbg.h --- Hardened DRBG front-end for FreeHSM C.
 *
 * Wraps OpenSSL's CTR_DRBG-AES-256 (the FIPS provider's in a FIPS run)
 * with :
 *   - Additional input from several sources (getrandom + RDRAND +
 *     /dev/urandom + clock jitter), SHA-384 conditioned, given to
 *     RAND_add with an entropy estimate of 0. OpenSSL seeds the DRBG.
 *   - The SP 800-90B health tests, applied to every byte returned by
 *     fhsm_drbg_bytes (not to key generation, which OpenSSL draws for
 *     directly) :
 *       * RCT : Repetition Count Test (C=6 for H=8, α=2^-40)
 *       * APT : Adaptive Proportion Test (W=512, C=19 for H=8, α=2^-40)
 *   - Continuous test (CRNGT) : compare 16-byte blocks across calls.
 *   - Additional-input refresh every 1 MiB OR every 3600 seconds,
 *     whichever comes first.
 *
 * On any health-test failure the module is latched into ERROR state;
 * the failing call returns FHSM_RV_RNG_FAILURE and every later
 * fhsm_drbg_bytes call FHSM_RV_FUNCTION_FAILED. The operator restarts
 * the service. See docs/RNG.md.
 *
 * Thread-safety : all state is guarded by a pthread mutex (g_mtx).
 * ========================================================================= */

#ifndef FHSM_DRBG_H
#define FHSM_DRBG_H

#include "fhsm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Initialise the hardened DRBG layer. Called from fhsm_crypto_init
 * after the FIPS provider has been loaded. */
fhsm_rv_t fhsm_drbg_init(void);

/* Public output entry point. Replaces the body of fhsm_rng_bytes in
 * production. Runs the multi-source seed if it has expired, fetches
 * bytes from RAND_bytes, runs RCT+APT+CRNGT on the output. */
fhsm_rv_t fhsm_drbg_bytes(uint8_t *out, size_t n);

/* Force a reseed from all entropy sources. Useful after fork() or
 * after a long idle period. Returns FHSM_RV_OK if at least one source
 * yielded entropy, FHSM_RV_RNG_FAILURE otherwise. */
fhsm_rv_t fhsm_drbg_reseed(void);

/* Health report (for /proc-style introspection) :
 *   bytes_emitted : total bytes returned to callers since init
 *   reseeds       : number of reseed events
 *   rct_failures  : number of RCT alarms (always 0 unless ERROR)
 *   apt_failures  : same for APT
 *   crngt_failures: same for CRNGT */
typedef struct fhsm_drbg_stats_s {
    uint64_t bytes_emitted;
    uint32_t reseeds;
    uint32_t rct_failures;
    uint32_t apt_failures;
    uint32_t crngt_failures;
    uint32_t entropy_sources_active;  /* bitmask : 1=getrandom, 2=RDRAND, 4=/dev/urandom, 8=TSC */
} fhsm_drbg_stats_t;

void fhsm_drbg_get_stats(fhsm_drbg_stats_t *out);

/* Runs the health tests on caller-supplied bytes, with the module's own
 * state and cutoffs: FHSM_RV_OK, or FHSM_RV_RNG_FAILURE and the module
 * latched into ERROR, as for DRBG output. For tests/test_drbg_health.c;
 * not exported. */
fhsm_rv_t fhsm_drbg_health_check(const uint8_t *buf, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* FHSM_DRBG_H */
