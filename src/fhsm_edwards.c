/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ========================================================================= */
/* ===========================================================================
 * fhsm_edwards.c --- the check of an Ed25519 or Ed448 public key (#76).
 *
 *  Both curves are a*x^2 + y^2 = 1 + d*x^2*y^2 over GF(p):
 *
 *    Ed25519   p = 2^255 - 19           a = -1   d = -121665/121666
 *    Ed448     p = 2^448 - 2^224 - 1    a =  1   d = -39081
 *
 *  An encoding is y, little-endian, with the low bit of x in the top bit of
 *  the last byte. It names a point when y < p and
 *
 *    x^2 = (1 - y^2) / (a - d*y^2)
 *
 *  is a square, and when the bit is not set for x = 0. a is a square and d is
 *  not, on both curves, so no denominator here is ever zero.
 *
 *  A point is of small order when the cofactor, 8 or 4, takes it to the
 *  neutral element, the only point with y = 1. Doubling needs x^2 and y^2 and
 *  not x:
 *
 *    y(2P) = (y^2 - a*x^2) / (2 - a*x^2 - y^2)
 *
 *  so three doublings, or two, answer without a square root. A point with
 *  both a small-order part and another one is a valid key and is accepted.
 * ========================================================================= */
#include "fhsm_edwards.h"

#include <openssl/bn.h>

/* r = n / d mod p */
static int bn_div(BIGNUM *r, const BIGNUM *n, const BIGNUM *d,
                  const BIGNUM *p, BIGNUM *t, BN_CTX *ctx) {
    return BN_mod_inverse(t, d, p, ctx) != NULL && BN_mod_mul(r, n, t, p, ctx) == 1;
}

/* p, a and d of the curve. t is scratch. */
static int curve_params(fhsm_ed_curve_t curve, BIGNUM *p, BIGNUM *a, BIGNUM *d,
                        BIGNUM *t, BN_CTX *ctx) {
    if (curve == FHSM_ED25519) {
        BIGNUM *n = BN_CTX_get(ctx);
        return n != NULL
            && BN_set_word(p, 0) && BN_set_bit(p, 255) && BN_sub_word(p, 19)
            && BN_copy(a, p) != NULL && BN_sub_word(a, 1)
            && BN_copy(n, p) != NULL && BN_sub_word(n, 121665)
            && BN_set_word(d, 121666)
            && bn_div(d, n, d, p, t, ctx);
    }
    return BN_set_word(p, 0) && BN_set_bit(p, 448)
        && BN_set_word(t, 0) && BN_set_bit(t, 224)
        && BN_sub(p, p, t) && BN_sub_word(p, 1)
        && BN_one(a)
        && BN_copy(d, p) != NULL && BN_sub_word(d, 39081);
}

int fhsm_ed_pub_ok(fhsm_ed_curve_t curve, const uint8_t *pub, size_t len) {
    const size_t want = curve == FHSM_ED25519 ? 32 : 57;
    const int doublings = curve == FHSM_ED25519 ? 3 : 2;   /* cofactor 8, 4 */
    if (!pub || len != want) return 0;

    int rc = -1;
    BN_CTX *ctx = BN_CTX_new();
    if (!ctx) return -1;
    BN_CTX_start(ctx);
    BIGNUM *p = BN_CTX_get(ctx), *a = BN_CTX_get(ctx), *d = BN_CTX_get(ctx);
    BIGNUM *y = BN_CTX_get(ctx), *y2 = BN_CTX_get(ctx), *x2 = BN_CTX_get(ctx);
    BIGNUM *u = BN_CTX_get(ctx), *v = BN_CTX_get(ctx), *t = BN_CTX_get(ctx);
    if (!t || !curve_params(curve, p, a, d, t, ctx)) goto done;

    uint8_t le[57];
    for (size_t i = 0; i < len; i++) le[i] = pub[i];
    const int sign = le[len - 1] >> 7;
    le[len - 1] &= 0x7F;
    if (!BN_lebin2bn(le, (int)len, y)) goto done;
    if (BN_cmp(y, p) >= 0) { rc = 0; goto done; }

    for (int i = 0; ; i++) {
        /* x^2 = (1 - y^2) / (a - d*y^2) */
        if (!BN_mod_sqr(y2, y, p, ctx)
            || !BN_one(u) || !BN_mod_sub(u, u, y2, p, ctx)
            || !BN_mod_mul(v, d, y2, p, ctx) || !BN_mod_sub(v, a, v, p, ctx)
            || !bn_div(x2, u, v, p, t, ctx)) goto done;
        if (i == 0) {
            const int k = BN_kronecker(x2, p, ctx);
            if (k == -2) goto done;
            if (k == -1 || (k == 0 && sign)) { rc = 0; goto done; }
        }
        if (BN_is_one(y)) { rc = 0; goto done; }           /* small order */
        if (i == doublings) break;
        /* y = (y^2 - a*x^2) / (2 - a*x^2 - y^2) */
        if (!BN_mod_mul(v, a, x2, p, ctx)
            || !BN_mod_sub(u, y2, v, p, ctx)
            || !BN_mod_add(v, v, y2, p, ctx)
            || !BN_set_word(t, 2) || !BN_mod_sub(v, t, v, p, ctx)
            || !bn_div(y, u, v, p, t, ctx)) goto done;
    }
    rc = 1;
done:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return rc;
}
