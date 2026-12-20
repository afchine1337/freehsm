/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ========================================================================= */
/* ===========================================================================
 * fhsm_hss.c --- HSS/LMS signature verification (RFC 8554, SP 800-208).
 *
 *  Formats, all integers big-endian (RFC 8554 §3.3):
 *
 *    HSS public key   u32 L || LMS public key of the top tree
 *    LMS public key   u32 lms_type || u32 ots_type || I[16] || T[1][m]
 *    HSS signature    u32 Nspk || (LMS signature || LMS public key) * Nspk
 *                     || LMS signature
 *    LMS signature    u32 q || LM-OTS signature || u32 lms_type || path[h][m]
 *    LM-OTS signature u32 ots_type || C[n] || y[p][n]
 *
 *  The parameter sets are those of RFC 8554 §4.1 and §5.1 (SHA-256, n = 32)
 *  and SP 800-208 §4 (SHA-256/192, SHAKE256/256, SHAKE256/192). An LMS key
 *  whose LM-OTS type uses another hash or output length than its LMS type is
 *  refused: no parameter set of either document mixes them.
 *
 *  OpenSSL's LMS verifies one tree, from the bare LMS public key and the
 *  bare LMS signature. The levels of an HSS signature are walked here, the
 *  same way for both implementations, and each level is handed to one of
 *  them: the signed public key of the next level is the message of the one
 *  above it (RFC 8554 Algorithm 6, steps 3 to 5).
 * ========================================================================= */

#include "fhsm_hss.h"
#include "fhsm_pkcs11_mechanisms.h"

/* src/fhsm_pkcs11.c writes the mechanism out as CKM_HSS_OP, by its
 * convention; tied to the generated table here, where both are visible. */
_Static_assert(0x00004033UL == CKM_HSS,
               "CKM_HSS_OP in src/fhsm_pkcs11.c has drifted from the generated table");

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <string.h>

#define D_PBLC 0x8080u
#define D_MESG 0x8181u
#define D_LEAF 0x8282u
#define D_INTR 0x8383u

/* LM-OTS types 1..16: RFC 8554 Table 1, SP 800-208 Table 3. */
typedef struct { uint8_t shake, n, w; uint16_t p; uint8_t ls; } ots_param_t;
static const ots_param_t OTS[16] = {
    { 0, 32, 1, 265, 7 }, { 0, 32, 2, 133, 6 }, { 0, 32, 4, 67, 4 }, { 0, 32, 8, 34, 0 },
    { 0, 24, 1, 200, 8 }, { 0, 24, 2, 101, 6 }, { 0, 24, 4, 51, 4 }, { 0, 24, 8, 26, 0 },
    { 1, 32, 1, 265, 7 }, { 1, 32, 2, 133, 6 }, { 1, 32, 4, 67, 4 }, { 1, 32, 8, 34, 0 },
    { 1, 24, 1, 200, 8 }, { 1, 24, 2, 101, 6 }, { 1, 24, 4, 51, 4 }, { 1, 24, 8, 26, 0 },
};
static const ots_param_t *ots_param(uint32_t t) {
    return (t >= 1 && t <= 16) ? &OTS[t - 1] : NULL;
}

/* LMS types 5..24: RFC 8554 Table 2, SP 800-208 Table 2. */
typedef struct { uint8_t shake, m, h; } lms_param_t;
static const lms_param_t LMS[20] = {
    { 0, 32, 5 }, { 0, 32, 10 }, { 0, 32, 15 }, { 0, 32, 20 }, { 0, 32, 25 },
    { 0, 24, 5 }, { 0, 24, 10 }, { 0, 24, 15 }, { 0, 24, 20 }, { 0, 24, 25 },
    { 1, 32, 5 }, { 1, 32, 10 }, { 1, 32, 15 }, { 1, 32, 20 }, { 1, 32, 25 },
    { 1, 24, 5 }, { 1, 24, 10 }, { 1, 24, 15 }, { 1, 24, 20 }, { 1, 24, 25 },
};
static const lms_param_t *lms_param(uint32_t t) {
    return (t >= 5 && t <= 24) ? &LMS[t - 5] : NULL;
}

#define OTS_P_MAX 265u
#define N_MAX     32u

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static void put16(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v;
}

static size_t ots_sig_len(const ots_param_t *o) {
    return 4u + o->n + (size_t)o->p * o->n;
}
static size_t lms_sig_len(const lms_param_t *l, const ots_param_t *o) {
    return 4u + ots_sig_len(o) + 4u + (size_t)l->h * l->m;
}
static size_t lms_pub_len(const lms_param_t *l) {
    return 4u + 4u + 16u + l->m;
}

/* The LMS public key at `p`, exactly `len` bytes: known types, one hash and
 * one output length for the tree and its one-time keys. */
static int lms_pub_ok(const uint8_t *p, size_t len) {
    if (len < 8) return 0;
    const lms_param_t *l = lms_param(be32(p));
    const ots_param_t *o = ots_param(be32(p + 4));
    if (!l || !o || l->shake != o->shake || l->m != o->n) return 0;
    return len == lms_pub_len(l);
}

int fhsm_hss_pub_parse(const uint8_t *pub, size_t pub_len,
                       fhsm_hss_pub_info_t *info) {
    if (!pub || pub_len < 4) return 0;
    const uint32_t L = be32(pub);
    if (L < 1 || L > FHSM_HSS_MAX_LEVELS) return 0;
    if (!lms_pub_ok(pub + 4, pub_len - 4)) return 0;
    if (info) {
        info->levels   = L;
        info->lms_type = be32(pub + 4);
        info->ots_type = be32(pub + 8);
    }
    return 1;
}

int fhsm_hss_openssl_available(void) {
    ERR_set_mark();
    EVP_KEYMGMT *km = EVP_KEYMGMT_fetch(NULL, "LMS", NULL);
    EVP_SIGNATURE *sg = EVP_SIGNATURE_fetch(NULL, "LMS", NULL);
    const int ok = km != NULL && sg != NULL;
    EVP_SIGNATURE_free(sg);
    EVP_KEYMGMT_free(km);
    ERR_pop_to_mark();
    return ok;
}

/* ---- the module's own verifier ------------------------------------------ */

typedef struct {
    EVP_MD_CTX *ctx;
    EVP_MD     *sha256;
    EVP_MD     *shake256;
} hss_hash_t;

/* out = H(pre || a || b), truncated to n bytes for SHA-256/192, n bytes of
 * SHAKE256 output otherwise. 0 on success. */
static int hss_h(hss_hash_t *hh, int shake, size_t n,
                 const uint8_t *pre, size_t pre_len,
                 const uint8_t *a, size_t a_len,
                 const uint8_t *b, size_t b_len, uint8_t *out) {
    EVP_MD *md = shake ? hh->shake256 : hh->sha256;
    if (!md || EVP_DigestInit_ex2(hh->ctx, md, NULL) != 1
        || EVP_DigestUpdate(hh->ctx, pre, pre_len) != 1
        || (a_len && EVP_DigestUpdate(hh->ctx, a, a_len) != 1)
        || (b_len && EVP_DigestUpdate(hh->ctx, b, b_len) != 1))
        return -1;
    if (shake)
        return EVP_DigestFinalXOF(hh->ctx, out, n) == 1 ? 0 : -1;
    uint8_t full[32];
    unsigned int fl = 0;
    if (EVP_DigestFinal_ex(hh->ctx, full, &fl) != 1 || fl != 32) return -1;
    memcpy(out, full, n);
    return 0;
}

/* RFC 8554 §3.1.3: the i-th w-bit digit of S. */
static unsigned coef(const uint8_t *S, unsigned i, unsigned w) {
    return ((1u << w) - 1u) & (S[(i * w) / 8u] >> (8u - (w * (i % (8u / w)) + w)));
}

/* RFC 8554 Algorithm 4b: the candidate public key Kc of an LM-OTS
 * signature. `os` is the LM-OTS signature, its type already checked. */
static int ots_candidate(hss_hash_t *hh, const ots_param_t *o,
                         const uint8_t I[16], uint32_t q, const uint8_t *os,
                         const uint8_t *msg, size_t msg_len, uint8_t *kc) {
    const size_t n = o->n;
    const unsigned w = o->w, top = (1u << w) - 1u;
    const uint8_t *C = os + 4, *y = os + 4 + n;
    uint8_t pre[23], Q[N_MAX + 2], tmp[N_MAX];
    static uint8_t zero[1];
    uint8_t z[OTS_P_MAX * N_MAX];

    memcpy(pre, I, 16); put32(pre + 16, q); put16(pre + 20, D_MESG);
    if (hss_h(hh, o->shake, n, pre, 22, C, n, msg_len ? msg : zero, msg_len, Q) != 0)
        return -1;
    unsigned sum = 0;
    for (unsigned i = 0; i < (unsigned)(n * 8u) / w; ++i) sum += top - coef(Q, i, w);
    put16(Q + n, (sum << o->ls) & 0xFFFFu);

    for (unsigned i = 0; i < o->p; ++i) {
        memcpy(tmp, y + (size_t)i * n, n);
        put16(pre + 20, i);
        for (unsigned j = coef(Q, i, w); j < top; ++j) {
            pre[22] = (uint8_t)j;
            if (hss_h(hh, o->shake, n, pre, 23, tmp, n, NULL, 0, tmp) != 0) return -1;
        }
        memcpy(z + (size_t)i * n, tmp, n);
    }
    put16(pre + 20, D_PBLC);
    return hss_h(hh, o->shake, n, pre, 22, z, (size_t)o->p * n, NULL, 0, kc);
}

/* RFC 8554 Algorithm 6a for one LMS tree. 1 valid, 0 not, -1 error. */
static int lms_verify_own(hss_hash_t *hh,
                          const uint8_t *pub, size_t pub_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len) {
    if (!lms_pub_ok(pub, pub_len) || sig_len < 8) return 0;
    const uint32_t lt = be32(pub), ot = be32(pub + 4);
    const lms_param_t *l = lms_param(lt);
    const ots_param_t *o = ots_param(ot);
    const uint8_t *I = pub + 8, *T1 = pub + 24;
    const uint32_t q = be32(sig);
    if (be32(sig + 4) != ot || sig_len != lms_sig_len(l, o)) return 0;
    const uint8_t *rest = sig + 4 + ots_sig_len(o);
    if (be32(rest) != lt) return 0;
    if (q >= (1u << l->h)) return 0;
    const uint8_t *path = rest + 4;

    uint8_t kc[N_MAX], tmp[N_MAX], pre[22];
    if (ots_candidate(hh, o, I, q, sig + 4, msg, msg_len, kc) != 0) return -1;

    const size_t m = l->m;
    uint32_t node = (1u << l->h) + q;
    memcpy(pre, I, 16); put32(pre + 16, node); put16(pre + 20, D_LEAF);
    if (hss_h(hh, l->shake, m, pre, 22, kc, m, NULL, 0, tmp) != 0) return -1;
    for (unsigned i = 0; node > 1; ++i, node /= 2) {
        const uint8_t *pi = path + (size_t)i * m;
        uint8_t cur[N_MAX];
        memcpy(cur, tmp, m);
        put32(pre + 16, node / 2); put16(pre + 20, D_INTR);
        const int r = (node & 1u)
            ? hss_h(hh, l->shake, m, pre, 22, pi, m, cur, m, tmp)
            : hss_h(hh, l->shake, m, pre, 22, cur, m, pi, m, tmp);
        if (r != 0) return -1;
    }
    return CRYPTO_memcmp(tmp, T1, m) == 0 ? 1 : 0;
}

/* ---- OpenSSL's LMS --------------------------------------------------------- */

/* One LMS tree through the provider. 1 valid, 0 not, -1 error. */
static int lms_verify_ossl(const uint8_t *pub, size_t pub_len,
                           const uint8_t *msg, size_t msg_len,
                           const uint8_t *sig, size_t sig_len) {
    static const uint8_t zero[1];
    int r = -1;
    EVP_PKEY_CTX *kctx = NULL, *vctx = NULL;
    EVP_PKEY *pk = NULL;
    EVP_SIGNATURE *alg = NULL;
    /* The LMS keymgmt imports "pub", the XDR public key (lms_kmgmt.c.in in
     * OpenSSL 3.6, read there: the manual's example names the encoded
     * public key, which import does not take). */
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                          (void *)pub, pub_len),
        OSSL_PARAM_construct_end(),
    };
    kctx = EVP_PKEY_CTX_new_from_name(NULL, "LMS", NULL);
    if (!kctx || EVP_PKEY_fromdata_init(kctx) <= 0) goto done;
    if (EVP_PKEY_fromdata(kctx, &pk, EVP_PKEY_PUBLIC_KEY, params) <= 0) { r = 0; goto done; }
    alg = EVP_SIGNATURE_fetch(NULL, "LMS", NULL);
    vctx = alg ? EVP_PKEY_CTX_new_from_pkey(NULL, pk, NULL) : NULL;
    if (!vctx || EVP_PKEY_verify_message_init(vctx, alg, NULL) <= 0) goto done;
    r = EVP_PKEY_verify(vctx, sig, sig_len, msg_len ? msg : zero, msg_len) == 1 ? 1 : 0;
done:
    EVP_PKEY_CTX_free(vctx);
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_free(pk);
    EVP_PKEY_CTX_free(kctx);
    return r;
}

/* ---- the HSS levels ---------------------------------------------------------- */

static int lms_verify_one(fhsm_hss_backend_t be, hss_hash_t *hh,
                          const uint8_t *pub, size_t pub_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len) {
    /* Both get a tree whose public key and signature sizes are checked
     * here, so neither is asked about a structure the other would refuse
     * for another reason. */
    if (!lms_pub_ok(pub, pub_len) || sig_len < 8) return 0;
    const lms_param_t *l = lms_param(be32(pub));
    const ots_param_t *o = ots_param(be32(pub + 4));
    if (be32(sig + 4) != be32(pub + 4) || sig_len != lms_sig_len(l, o)) return 0;
    return be == FHSM_HSS_BACKEND_OPENSSL
         ? lms_verify_ossl(pub, pub_len, msg, msg_len, sig, sig_len)
         : lms_verify_own(hh, pub, pub_len, msg, msg_len, sig, sig_len);
}

/* RFC 8554 Algorithm 6. 1 valid, 0 not, -1 error. */
static int hss_walk(fhsm_hss_backend_t be, hss_hash_t *hh,
                    const uint8_t *pub, size_t pub_len,
                    const uint8_t *msg, size_t msg_len,
                    const uint8_t *sig, size_t sig_len) {
    if (sig_len < 4) return 0;
    const uint32_t L = be32(pub), nspk = be32(sig);
    if (nspk + 1u != L) return 0;
    const uint8_t *key = pub + 4;
    size_t key_len = pub_len - 4, off = 4;
    for (uint32_t k = 0; k < nspk; ++k) {
        if (sig_len - off < 8) return 0;
        const ots_param_t *o = ots_param(be32(sig + off + 4));
        if (!o) return 0;
        const size_t lt_off = 4 + ots_sig_len(o);
        if (sig_len - off < lt_off + 4) return 0;
        const lms_param_t *l = lms_param(be32(sig + off + lt_off));
        if (!l) return 0;
        const size_t sl = lms_sig_len(l, o);
        if (sig_len - off < sl) return 0;
        const uint8_t *s = sig + off;
        off += sl;
        if (sig_len - off < 4) return 0;
        const lms_param_t *pl = lms_param(be32(sig + off));
        if (!pl) return 0;
        const size_t pk_len = lms_pub_len(pl);
        if (sig_len - off < pk_len || !lms_pub_ok(sig + off, pk_len)) return 0;
        const int r = lms_verify_one(be, hh, key, key_len, sig + off, pk_len, s, sl);
        if (r != 1) return r;
        key = sig + off;
        key_len = pk_len;
        off += pk_len;
    }
    return lms_verify_one(be, hh, key, key_len, msg, msg_len, sig + off, sig_len - off);
}

fhsm_rv_t fhsm_hss_verify(const uint8_t *pub, size_t pub_len,
                          const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len,
                          fhsm_hss_backend_t backend) {
    if (!fhsm_hss_pub_parse(pub, pub_len, NULL)) return FHSM_RV_SIGNATURE_INVALID;
    if (!sig || (!msg && msg_len)) return FHSM_RV_SIGNATURE_INVALID;
    const int have_ossl = fhsm_hss_openssl_available();
    if (backend == FHSM_HSS_BACKEND_AUTO)
        backend = have_ossl ? FHSM_HSS_BACKEND_OPENSSL : FHSM_HSS_BACKEND_OWN;
    else if (backend == FHSM_HSS_BACKEND_OPENSSL && !have_ossl)
        return FHSM_RV_MECHANISM_INVALID;

    ERR_set_mark();
    hss_hash_t hh = { NULL, NULL, NULL };
    fhsm_rv_t rv = FHSM_RV_FUNCTION_FAILED;
    if (backend == FHSM_HSS_BACKEND_OWN) {
        hh.ctx = EVP_MD_CTX_new();
        if (!hh.ctx) { rv = FHSM_RV_HOST_MEMORY; goto done; }
        hh.sha256   = EVP_MD_fetch(NULL, "SHA256", NULL);
        hh.shake256 = EVP_MD_fetch(NULL, "SHAKE256", NULL);
    }
    {
        const int r = hss_walk(backend, &hh, pub, pub_len, msg, msg_len, sig, sig_len);
        rv = r == 1 ? FHSM_RV_OK : r == 0 ? FHSM_RV_SIGNATURE_INVALID
                                          : FHSM_RV_FUNCTION_FAILED;
    }
done:
    EVP_MD_free(hh.shake256);
    EVP_MD_free(hh.sha256);
    EVP_MD_CTX_free(hh.ctx);
    ERR_pop_to_mark();
    return rv;
}
