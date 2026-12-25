/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ========================================================================= */
/* ===========================================================================
 * fhsm_edwards.h --- is this an Ed25519 or Ed448 public key? (#76)
 *
 *  EVP_PKEY_public_check does not answer it: OpenSSL decodes the point only
 *  in its FIPS provider, and the default provider takes any string of the
 *  right length. Neither refuses a point of small order.
 * ========================================================================= */
#ifndef FHSM_EDWARDS_H
#define FHSM_EDWARDS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum { FHSM_ED25519 = 0, FHSM_ED448 } fhsm_ed_curve_t;

/* 1 when `pub` encodes a point of the curve as RFC 8032 (5.1.3, 5.2.3) has
 * it decoded, and the point is not of small order; 0 when not; -1 when that
 * could not be computed. The key is public: the time taken depends on it. */
int fhsm_ed_pub_ok(fhsm_ed_curve_t curve, const uint8_t *pub, size_t len);

#ifdef __cplusplus
}
#endif
#endif /* FHSM_EDWARDS_H */
