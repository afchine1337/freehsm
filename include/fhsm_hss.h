/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ========================================================================= */
/* ===========================================================================
 * fhsm_hss.h --- HSS/LMS signature verification (RFC 8554, SP 800-208).
 *
 *  Verification only. HSS signing is stateful: every one-time key may be
 *  used once, and the token store has no counter that survives a crash
 *  without reuse. CKM_HSS_KEY_PAIR_GEN and signing wait for that store.
 *
 *  Two implementations of the same check:
 *
 *    OpenSSL  the "LMS" signature of OpenSSL 3.6 and later, built with
 *             enable-lms. It verifies one LMS level; the HSS levels are
 *             chained here. The one used in strict mode, which never
 *             verifies with code outside the provider.
 *    own      RFC 8554 Algorithms 4b, 6a and 8 over the provider's SHA-256
 *             and SHAKE256, for OpenSSL 3.5 and builds without enable-lms.
 *
 *  Both are given the same input and must give the same answer;
 *  tests/test_hss_backends.c compares them where OpenSSL has LMS.
 * ========================================================================= */
#ifndef FHSM_HSS_H
#define FHSM_HSS_H

#include "fhsm_common.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* RFC 8554 §6: L is between 1 and 8. */
#define FHSM_HSS_MAX_LEVELS 8u

/* What an HSS public key says about itself: the number of levels, and the
 * LMS and LM-OTS types of the top tree (PKCS#11 v3.2 CKA_HSS_LEVELS,
 * CKA_HSS_LMS_TYPE, CKA_HSS_LMOTS_TYPE). */
typedef struct {
    uint32_t levels;
    uint32_t lms_type;
    uint32_t ots_type;
} fhsm_hss_pub_info_t;

typedef enum {
    FHSM_HSS_BACKEND_AUTO = 0,   /* OpenSSL where it has LMS, else own */
    FHSM_HSS_BACKEND_OWN,
    FHSM_HSS_BACKEND_OPENSSL
} fhsm_hss_backend_t;

/* 1 when `pub` is an HSS public key this module can verify with: u32 L in
 * 1..8, then an LMS public key of a known LMS type whose LM-OTS type uses
 * the same hash and output length, at its exact length. 0 otherwise.
 * `info` may be NULL. */
int fhsm_hss_pub_parse(const uint8_t *pub, size_t pub_len,
                       fhsm_hss_pub_info_t *info);

/* 1 when the providers loaded serve the LMS signature (OpenSSL 3.6 and
 * later, built with enable-lms). Leaves the error queue as it found it. */
int fhsm_hss_openssl_available(void);

/* Verify an HSS signature (RFC 8554 Algorithm 6) over `msg`.
 *
 *   FHSM_RV_OK                 the signature is valid
 *   FHSM_RV_SIGNATURE_INVALID  it is not, or it is malformed
 *   FHSM_RV_MECHANISM_INVALID  FHSM_HSS_BACKEND_OPENSSL asked, not served
 *   FHSM_RV_HOST_MEMORY        allocation
 *   FHSM_RV_FUNCTION_FAILED    a digest the own backend needs is missing
 *
 * The public key is checked with fhsm_hss_pub_parse first. */
fhsm_rv_t fhsm_hss_verify(const uint8_t *pub, size_t pub_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len,
                          fhsm_hss_backend_t backend);

#ifdef __cplusplus
}
#endif

#endif /* FHSM_HSS_H */
