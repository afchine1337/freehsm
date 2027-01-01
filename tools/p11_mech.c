/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * tools/p11_mech.c --- mechanism parameters, typed. See p11_mech.h.
 *
 *  Pure text and bytes, no module: tests/test_p11_mech.c checks the layouts
 *  field by field, anywhere.
 * ========================================================================= */
#include "p11_mech.h"
#include "p11_names.h"
#include "p11_template.h"

#include <openssl/crypto.h>

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- the parameter structures, PKCS#11 v3.2, in this process's layout ---- */

typedef unsigned long ul;

struct gcm_p    { unsigned char *pIv; ul ulIvLen, ulIvBits; unsigned char *pAAD; ul ulAADLen, ulTagBits; };
struct ccm_p    { ul ulDataLen; unsigned char *pNonce; ul ulNonceLen; unsigned char *pAAD; ul ulAADLen, ulMACLen; };
struct ctr_p    { ul ulCounterBits; unsigned char cb[16]; };
struct cpoly_p  { unsigned char *pNonce; ul ulNonceLen; unsigned char *pAAD; ul ulAADLen; };
struct pss_p    { ul hashAlg, mgf, sLen; };
struct oaep_p   { ul hashAlg, mgf, source; void *pSourceData; ul ulSourceDataLen; };
struct ecdh_p   { ul kdf, ulSharedDataLen; unsigned char *pSharedData; ul ulPublicDataLen; unsigned char *pPublicData; };
struct eddsa_p  { unsigned char phFlag; ul ulContextDataLen; unsigned char *pContextData; };
struct ctx_p    { ul hedgeVariant; unsigned char *pContext; ul ulContextLen; };
struct hkdf_p   { unsigned char bExtract, bExpand; ul prfHashMechanism, ulSaltType; void *pSalt;
                  ul ulSaltLen; ul hSaltKey; void *pInfo; ul ulInfoLen; };

struct kmac_p   { ul hKey, ulMacLength; void *pCustomizationString; ul ulCustomizationStringLen; };

/* --- constants the parameters name --------------------------------------- */

struct named { const char *n; ul v; };

static const struct named consts[] = {
    { "CKG_MGF1_SHA1", 1 },      { "CKG_MGF1_SHA256", 2 },    { "CKG_MGF1_SHA384", 3 },
    { "CKG_MGF1_SHA512", 4 },    { "CKG_MGF1_SHA224", 5 },    { "CKG_MGF1_SHA3_224", 6 },
    { "CKG_MGF1_SHA3_256", 7 },  { "CKG_MGF1_SHA3_384", 8 },  { "CKG_MGF1_SHA3_512", 9 },
    { "CKD_NULL", 1 },           { "CKD_SHA1_KDF", 2 },       { "CKD_SHA224_KDF", 5 },
    { "CKD_SHA256_KDF", 6 },     { "CKD_SHA384_KDF", 7 },     { "CKD_SHA512_KDF", 8 },
    { "CKD_SHA3_224_KDF", 0xA }, { "CKD_SHA3_256_KDF", 0xB }, { "CKD_SHA3_384_KDF", 0xC },
    { "CKD_SHA3_512_KDF", 0xD },
    { "CKH_HEDGE_PREFERRED", 0 }, { "CKH_HEDGE_REQUIRED", 1 }, { "CKH_DETERMINISTIC_REQUIRED", 2 },
    { "CKZ_DATA_SPECIFIED", 1 },
    { "CKF_HKDF_SALT_NULL", 1 }, { "CKF_HKDF_SALT_DATA", 2 }, { "CKF_HKDF_SALT_KEY", 4 },
};

/* The hashes PSS, OAEP and HKDF name: their MGF1 and their length. */
struct hash { ul ckm; const char *tag; ul mgf; ul len; };
static const struct hash hashes[] = {
    { 0x220, "SHA1",     1, 20 }, { 0x255, "SHA224",   5, 28 }, { 0x250, "SHA256",   2, 32 },
    { 0x260, "SHA384",   3, 48 }, { 0x270, "SHA512",   4, 64 }, { 0x2B5, "SHA3_224", 6, 28 },
    { 0x2B0, "SHA3_256", 7, 32 }, { 0x2C0, "SHA3_384", 8, 48 }, { 0x2D0, "SHA3_512", 9, 64 },
};

static const struct hash *hash_of(ul ckm) {
    for (size_t i = 0; i < sizeof hashes / sizeof hashes[0]; i++)
        if (hashes[i].ckm == ckm) return &hashes[i];
    return NULL;
}

static const char *const_name(const char *prefix, ul v) {
    size_t pl = strlen(prefix);
    for (size_t i = 0; i < sizeof consts / sizeof consts[0]; i++)
        if (!strncmp(consts[i].n, prefix, pl) && consts[i].v == v) return consts[i].n;
    return NULL;
}

/* --- families ------------------------------------------------------------ */

static int ends(const char *s, const char *suffix) {
    size_t n = strlen(s), m = strlen(suffix);
    return n >= m && !strcmp(s + n - m, suffix);
}

enum p11_mech_family p11_mech_family_of(unsigned long type) {
    const char *n = p11_ckm_name(type);
    if (!n) return P11_FAM_NONE;
    if (!strcmp(n, "CKM_AES_GCM") || !strcmp(n, "CKM_AES_GMAC")) return P11_FAM_GCM;
    if (ends(n, "_CCM"))                                        return P11_FAM_CCM;
    if (ends(n, "_CTR"))                                        return P11_FAM_CTR;
    if (!strcmp(n, "CKM_CHACHA20_POLY1305"))                    return P11_FAM_CHACHA_POLY;
    if (ends(n, "_PSS"))                                        return P11_FAM_PSS;
    if (!strcmp(n, "CKM_RSA_PKCS_OAEP"))                        return P11_FAM_OAEP;
    if (!strcmp(n, "CKM_ECDH1_DERIVE") || !strcmp(n, "CKM_ECDH1_COFACTOR_DERIVE"))
        return P11_FAM_ECDH;
    if (!strcmp(n, "CKM_EDDSA"))                                return P11_FAM_EDDSA;
    if ((strstr(n, "ML_DSA") || strstr(n, "SLH_DSA")) && !ends(n, "_KEY_PAIR_GEN"))
        return P11_FAM_SIGN_CTX;
    if (!strcmp(n, "CKM_HKDF_DERIVE") || !strcmp(n, "CKM_HKDF_DATA")) return P11_FAM_HKDF;
    if (ends(n, "_GENERAL"))                                    return P11_FAM_MAC_GENERAL;
    if (!strcmp(n, "CKM_KMAC128") || !strcmp(n, "CKM_KMAC256")) return P11_FAM_KMAC;
    if (!strncmp(n, "CKM_AES_KEY_WRAP", 16))                    return P11_FAM_IV_OPT;
    if (ends(n, "_CBC") || ends(n, "_CBC_PAD") || ends(n, "_CTS") || ends(n, "_OFB")
        || strstr(n, "_CFB") || !strcmp(n, "CKM_AES_XTS"))
        return P11_FAM_IV;
    return P11_FAM_NONE;
}

const char *p11_mech_help(unsigned long type) {
    switch (p11_mech_family_of(type)) {
    case P11_FAM_IV:          return "iv = ... (required)";
    case P11_FAM_IV_OPT:      return "iv = ... (optional: the standard's default IV without)";
    case P11_FAM_GCM:         return "CK_GCM_PARAMS: iv, aad, tag_bits (128), iv_bits (the IV's length)";
    case P11_FAM_CCM:         return "CK_CCM_PARAMS: nonce, aad, mac_len (16), data_len (the data's)";
    case P11_FAM_CTR:         return "CK_AES_CTR_PARAMS: cb (16 bytes), counter_bits (128)";
    case P11_FAM_CHACHA_POLY: return "CK_SALSA20_CHACHA20_POLY1305_PARAMS: nonce, aad";
    case P11_FAM_PSS:         return "CK_RSA_PKCS_PSS_PARAMS: hash, mgf, salt_len (the hash's own)";
    case P11_FAM_OAEP:        return "CK_RSA_PKCS_OAEP_PARAMS: hash (CKM_SHA256), mgf, label";
    case P11_FAM_ECDH:        return "CK_ECDH1_DERIVE_PARAMS: public (the peer's point), kdf (CKD_NULL), shared";
    case P11_FAM_EDDSA:       return "CK_EDDSA_PARAMS: ph (false), context -- none: no parameter";
    case P11_FAM_SIGN_CTX:    return "CK_SIGN_ADDITIONAL_CONTEXT: hedge, context -- none: no parameter";
    case P11_FAM_HKDF:        return "CK_HKDF_PARAMS: prf (CKM_SHA256), extract, expand (true), salt or salt_key, info";
    case P11_FAM_MAC_GENERAL: return "CK_MAC_GENERAL_PARAMS: length (required)";
    case P11_FAM_KMAC:        return "CK_KMAC_PARAMS: length (32, or 64 for KMAC256), customization, key (the operation's)";
    case P11_FAM_NONE:
    default:                  return "no parameter (raw = ... sends bytes anyway)";
    }
}

/* --- the fields as typed ------------------------------------------------- */

struct field { char *k, *v; int line, used; };
struct fields { struct field f[24]; size_t n; char *text; };
struct perr { char *msg; size_t cap; };

#if defined(__GNUC__) || defined(__clang__)
__attribute__((format(printf, 2, 3)))
#endif
static int fail(struct perr *pe, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(pe->msg, pe->cap, fmt, ap);
    va_end(ap);
    return -1;
}

static char *trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n && isspace((unsigned char)s[n-1])) s[--n] = '\0';
    return s;
}

static int split(const char *text, struct fields *fs, struct perr *pe) {
    memset(fs, 0, sizeof *fs);
    if (!text) return 0;
    size_t tl = strlen(text);
    fs->text = malloc(tl + 1);
    if (!fs->text) return fail(pe, "out of memory");
    memcpy(fs->text, text, tl + 1);
    int line = 0;
    for (char *l = fs->text, *next; l; l = next) {
        next = strchr(l, '\n');
        if (next) *next++ = '\0';
        line++;
        int inq = 0;
        for (char *p = l; *p; p++) {
            if (*p == '\\' && inq && p[1]) { p++; continue; }
            if (*p == '"') inq = !inq;
            else if (*p == '#' && !inq) { *p = '\0'; break; }
        }
        char *t = trim(l);
        if (!*t) continue;
        char *eq = strchr(t, '=');
        if (!eq) return fail(pe, "line %d: no '=': write name = value", line);
        *eq = '\0';
        char *k = trim(t);
        for (char *p = k; *p; p++) *p = (char)tolower((unsigned char)*p);
        for (size_t i = 0; i < fs->n; i++)
            if (!strcmp(fs->f[i].k, k)) return fail(pe, "line %d: \"%s\" is given twice", line, k);
        if (fs->n == sizeof fs->f / sizeof fs->f[0]) return fail(pe, "line %d: too many fields", line);
        fs->f[fs->n].k = k;
        fs->f[fs->n].v = trim(eq + 1);
        fs->f[fs->n].line = line;
        fs->n++;
    }
    return 0;
}

static void fields_free(struct fields *fs) {
    if (fs->text) { OPENSSL_cleanse(fs->text, strlen(fs->text)); free(fs->text); }
    memset(fs, 0, sizeof *fs);
}

static struct field *get(struct fields *fs, const char *k) {
    for (size_t i = 0; i < fs->n; i++)
        if (!strcmp(fs->f[i].k, k)) { fs->f[i].used = 1; return &fs->f[i]; }
    return NULL;
}

static int number(const char *s, ul *out) {
    if (!*s || *s == '-') return -1;
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 0);
    if (errno || *end) return -1;
    *out = v;
    return 0;
}

/* A CK_ULONG: a number, a constant this file names, a CKM_ (with or without
 * its prefix), or a CKO_/CKK_/CKC_ name. */
static int ulong_field(struct fields *fs, const char *k, ul def, ul *out, int *given,
                       struct perr *pe) {
    struct field *f = get(fs, k);
    if (given) *given = f != NULL;
    if (!f) { *out = def; return 0; }
    if (!number(f->v, out)) return 0;
    for (size_t i = 0; i < sizeof consts / sizeof consts[0]; i++)
        if (!strcmp(consts[i].n, f->v)) { *out = consts[i].v; return 0; }
    unsigned long v;
    if (!p11_ckm_parse(f->v, &v) || !p11_const_parse(f->v, &v)) { *out = v; return 0; }
    return fail(pe, "line %d: %s = \"%s\" is neither a number nor a constant", f->line, k, f->v);
}

static int bool_field(struct fields *fs, const char *k, int def, unsigned char *out,
                      struct perr *pe) {
    struct field *f = get(fs, k);
    if (!f) { *out = (unsigned char)def; return 0; }
    const char *v = f->v;
    if (!strcmp(v, "true") || !strcmp(v, "yes") || !strcmp(v, "1"))  { *out = 1; return 0; }
    if (!strcmp(v, "false") || !strcmp(v, "no") || !strcmp(v, "0")) { *out = 0; return 0; }
    return fail(pe, "line %d: %s = \"%s\" is not true or false", f->line, k, v);
}

/* Bytes, kept in the mechanism's buffer `slot`. */
static int bytes_field(struct fields *fs, const char *k, int required, struct p11_mech *m,
                       int slot, struct perr *pe) {
    struct field *f = get(fs, k);
    if (!f) return required ? fail(pe, "%s is required: %s", k, p11_mech_help(m->type)) : 0;
    char err[200];
    if (p11_bytes_parse(f->v, &m->buf[slot], &m->buf_len[slot], err, sizeof err))
        return fail(pe, "line %d: %s: %s", f->line, k, err);
    if (required && !m->buf_len[slot]) return fail(pe, "line %d: %s is empty", f->line, k);
    return 0;
}

static void *param_alloc(struct p11_mech *m, size_t size) {
    m->param = calloc(1, size);
    m->param_len = m->param ? size : 0;
    return m->param;
}

/* The hash a PSS mechanism names: CKM_SHA384_RSA_PKCS_PSS, SHA-384. */
static ul hash_in_name(ul type) {
    const char *n = p11_ckm_name(type);
    if (!n || strncmp(n, "CKM_", 4)) return 0x250;
    for (size_t i = 0; i < sizeof hashes / sizeof hashes[0]; i++) {
        size_t tl = strlen(hashes[i].tag);
        if (!strncmp(n + 4, hashes[i].tag, tl) && n[4 + tl] == '_') return hashes[i].ckm;
    }
    return 0x250;   /* CKM_RSA_PKCS_PSS, CKM_RSA_PKCS_OAEP: SHA-256 */
}

/* --- building ------------------------------------------------------------ */

static int build(struct p11_mech *m, struct fields *fs, struct perr *pe) {
    struct field *raw = get(fs, "raw");
    if (raw) {
        if (fs->n != 1) return fail(pe, "line %d: raw = ... is the whole parameter: no other field",
                                    raw->line);
        char err[200];
        if (p11_bytes_parse(raw->v, &m->buf[0], &m->buf_len[0], err, sizeof err))
            return fail(pe, "line %d: raw: %s", raw->line, err);
        m->raw = 1;
        m->param = m->buf[0];
        m->param_len = (ul)m->buf_len[0];
        return 0;
    }
    switch (m->family) {
    case P11_FAM_NONE:
        return 0;
    case P11_FAM_IV:
    case P11_FAM_IV_OPT:
        if (bytes_field(fs, "iv", m->family == P11_FAM_IV, m, 0, pe)) return -1;
        m->param = m->buf[0];
        m->param_len = (ul)m->buf_len[0];
        return 0;
    case P11_FAM_GCM: {
        struct gcm_p *p = param_alloc(m, sizeof *p);
        if (!p) return fail(pe, "out of memory");
        if (bytes_field(fs, "iv", 0, m, 0, pe) || bytes_field(fs, "aad", 0, m, 1, pe)) return -1;
        p->pIv = m->buf[0];  p->ulIvLen = (ul)m->buf_len[0];
        p->pAAD = m->buf[1]; p->ulAADLen = (ul)m->buf_len[1];
        if (ulong_field(fs, "tag_bits", 128, &p->ulTagBits, NULL, pe)
            || ulong_field(fs, "iv_bits", p->ulIvLen * 8, &p->ulIvBits, NULL, pe)) return -1;
        return 0;
    }
    case P11_FAM_CCM: {
        struct ccm_p *p = param_alloc(m, sizeof *p);
        if (!p) return fail(pe, "out of memory");
        if (bytes_field(fs, "nonce", 1, m, 0, pe) || bytes_field(fs, "aad", 0, m, 1, pe)) return -1;
        p->pNonce = m->buf[0]; p->ulNonceLen = (ul)m->buf_len[0];
        p->pAAD = m->buf[1];   p->ulAADLen = (ul)m->buf_len[1];
        if (ulong_field(fs, "mac_len", 16, &p->ulMACLen, NULL, pe)
            || ulong_field(fs, "data_len", 0, &p->ulDataLen, &m->data_len_typed, pe)) return -1;
        return 0;
    }
    case P11_FAM_CTR: {
        struct ctr_p *p = param_alloc(m, sizeof *p);
        if (!p) return fail(pe, "out of memory");
        if (bytes_field(fs, "cb", 1, m, 0, pe)) return -1;
        if (m->buf_len[0] != 16) return fail(pe, "cb is %zu bytes: a counter block is 16", m->buf_len[0]);
        memcpy(p->cb, m->buf[0], 16);
        return ulong_field(fs, "counter_bits", 128, &p->ulCounterBits, NULL, pe);
    }
    case P11_FAM_CHACHA_POLY: {
        struct cpoly_p *p = param_alloc(m, sizeof *p);
        if (!p) return fail(pe, "out of memory");
        if (bytes_field(fs, "nonce", 1, m, 0, pe) || bytes_field(fs, "aad", 0, m, 1, pe)) return -1;
        p->pNonce = m->buf[0]; p->ulNonceLen = (ul)m->buf_len[0];
        p->pAAD = m->buf[1];   p->ulAADLen = (ul)m->buf_len[1];
        return 0;
    }
    case P11_FAM_PSS:
    case P11_FAM_OAEP: {
        ul hash, mgf, extra;
        if (ulong_field(fs, "hash", hash_in_name(m->type), &hash, NULL, pe)) return -1;
        const struct hash *h = hash_of(hash);
        if (ulong_field(fs, "mgf", h ? h->mgf : 0, &mgf, NULL, pe)) return -1;
        if (m->family == P11_FAM_PSS) {
            if (ulong_field(fs, "salt_len", h ? h->len : 0, &extra, NULL, pe)) return -1;
            struct pss_p *p = param_alloc(m, sizeof *p);
            if (!p) return fail(pe, "out of memory");
            p->hashAlg = hash; p->mgf = mgf; p->sLen = extra;
            return 0;
        }
        if (ulong_field(fs, "source", 1 /* CKZ_DATA_SPECIFIED */, &extra, NULL, pe)) return -1;
        if (bytes_field(fs, "label", 0, m, 0, pe)) return -1;
        struct oaep_p *p = param_alloc(m, sizeof *p);
        if (!p) return fail(pe, "out of memory");
        p->hashAlg = hash; p->mgf = mgf; p->source = extra;
        p->pSourceData = m->buf[0]; p->ulSourceDataLen = (ul)m->buf_len[0];
        return 0;
    }
    case P11_FAM_ECDH: {
        struct ecdh_p *p = param_alloc(m, sizeof *p);
        if (!p) return fail(pe, "out of memory");
        if (bytes_field(fs, "public", 1, m, 0, pe) || bytes_field(fs, "shared", 0, m, 1, pe)) return -1;
        p->pPublicData = m->buf[0]; p->ulPublicDataLen = (ul)m->buf_len[0];
        p->pSharedData = m->buf[1]; p->ulSharedDataLen = (ul)m->buf_len[1];
        return ulong_field(fs, "kdf", 1 /* CKD_NULL */, &p->kdf, NULL, pe);
    }
    case P11_FAM_EDDSA: {
        if (fs->n == 0) return 0;               /* pure EdDSA: no parameter */
        struct eddsa_p *p = param_alloc(m, sizeof *p);
        if (!p) return fail(pe, "out of memory");
        if (bool_field(fs, "ph", 0, &p->phFlag, pe) || bytes_field(fs, "context", 0, m, 0, pe))
            return -1;
        p->pContextData = m->buf[0]; p->ulContextDataLen = (ul)m->buf_len[0];
        return 0;
    }
    case P11_FAM_SIGN_CTX: {
        if (fs->n == 0) return 0;
        struct ctx_p *p = param_alloc(m, sizeof *p);
        if (!p) return fail(pe, "out of memory");
        if (ulong_field(fs, "hedge", 0, &p->hedgeVariant, NULL, pe)
            || bytes_field(fs, "context", 0, m, 0, pe)) return -1;
        p->pContext = m->buf[0]; p->ulContextLen = (ul)m->buf_len[0];
        return 0;
    }
    case P11_FAM_HKDF: {
        struct hkdf_p *p = param_alloc(m, sizeof *p);
        if (!p) return fail(pe, "out of memory");
        if (bool_field(fs, "extract", 1, &p->bExtract, pe) || bool_field(fs, "expand", 1, &p->bExpand, pe)
            || ulong_field(fs, "prf", 0x250 /* CKM_SHA256 */, &p->prfHashMechanism, NULL, pe)
            || bytes_field(fs, "salt", 0, m, 0, pe) || bytes_field(fs, "info", 0, m, 1, pe))
            return -1;
        int keyed;
        if (ulong_field(fs, "salt_key", 0, &p->hSaltKey, &keyed, pe)) return -1;
        if (keyed && m->buf_len[0]) return fail(pe, "salt and salt_key: one or the other");
        p->pSalt = m->buf[0]; p->ulSaltLen = (ul)m->buf_len[0];
        p->pInfo = m->buf[1]; p->ulInfoLen = (ul)m->buf_len[1];
        ul st_def = keyed ? 4UL : m->buf_len[0] ? 2UL : 1UL;
        return ulong_field(fs, "salt_type", st_def, &p->ulSaltType, NULL, pe);
    }
    case P11_FAM_KMAC: {
        struct kmac_p *p = param_alloc(m, sizeof *p);
        if (!p) return fail(pe, "out of memory");
        if (bytes_field(fs, "customization", 0, m, 0, pe)) return -1;
        p->pCustomizationString = m->buf[0]; p->ulCustomizationStringLen = (ul)m->buf_len[0];
        if (ulong_field(fs, "length", m->type == 0x1E ? 32 : 64, &p->ulMacLength, NULL, pe)) return -1;
        return ulong_field(fs, "key", 0, &p->hKey, &m->key_typed, pe);
    }
    case P11_FAM_MAC_GENERAL: {
        ul *p = param_alloc(m, sizeof *p);
        if (!p) return fail(pe, "out of memory");
        int given;
        if (ulong_field(fs, "length", 0, p, &given, pe)) return -1;
        if (!given) return fail(pe, "length is required: %s", p11_mech_help(m->type));
        return 0;
    }
    }
    return 0;
}

static const char *family_fields(enum p11_mech_family f) {
    switch (f) {
    case P11_FAM_IV: case P11_FAM_IV_OPT: return "iv";
    case P11_FAM_GCM:         return "iv, aad, tag_bits, iv_bits";
    case P11_FAM_CCM:         return "nonce, aad, mac_len, data_len";
    case P11_FAM_CTR:         return "cb, counter_bits";
    case P11_FAM_CHACHA_POLY: return "nonce, aad";
    case P11_FAM_PSS:         return "hash, mgf, salt_len";
    case P11_FAM_OAEP:        return "hash, mgf, source, label";
    case P11_FAM_ECDH:        return "public, kdf, shared";
    case P11_FAM_EDDSA:       return "ph, context";
    case P11_FAM_SIGN_CTX:    return "hedge, context";
    case P11_FAM_HKDF:        return "prf, extract, expand, salt, salt_key, salt_type, info";
    case P11_FAM_MAC_GENERAL: return "length";
    case P11_FAM_KMAC:        return "length, customization, key";
    case P11_FAM_NONE:
    default:                  return "none";
    }
}

int p11_mech_parse(const char *mech, const char *params, struct p11_mech *out,
                   char *err, size_t cap) {
    struct perr pe = { err, cap };
    memset(out, 0, sizeof *out);
    if (cap) err[0] = '\0';
    char name[128];
    snprintf(name, sizeof name, "%s", mech ? mech : "");
    char *n = trim(name);
    unsigned long type;
    if (!*n) return fail(&pe, "no mechanism");
    if (p11_ckm_parse(n, &type) && number(n, &type))
        return fail(&pe, "\"%s\" is not a mechanism", n);
    out->type = type;
    out->family = p11_mech_family_of(type);

    struct fields fs;
    int rc = split(params, &fs, &pe);
    if (!rc) rc = build(out, &fs, &pe);
    for (size_t i = 0; !rc && i < fs.n; i++)
        if (!fs.f[i].used)
            rc = fail(&pe, "line %d: \"%s\" is not a field of this mechanism's parameter (%s)",
                      fs.f[i].line, fs.f[i].k, family_fields(out->family));
    fields_free(&fs);
    if (rc) p11_mech_free(out);
    return rc;
}

void p11_mech_free(struct p11_mech *m) {
    if (!m) return;
    int param_is_buf = m->param == m->buf[0];
    for (int i = 0; i < P11_MECH_BUFS; i++)
        if (m->buf[i]) { OPENSSL_cleanse(m->buf[i], m->buf_len[i]); free(m->buf[i]); }
    if (m->param && !param_is_buf) { OPENSSL_cleanse(m->param, m->param_len); free(m->param); }
    memset(m, 0, sizeof *m);
}

void p11_mech_set_data_len(struct p11_mech *m, size_t len) {
    if (m && m->family == P11_FAM_CCM && !m->raw && !m->data_len_typed && m->param)
        ((struct ccm_p *)m->param)->ulDataLen = (ul)len;
}

void p11_mech_set_key(struct p11_mech *m, unsigned long key) {
    if (m && m->family == P11_FAM_KMAC && !m->raw && !m->key_typed && m->param)
        ((struct kmac_p *)m->param)->hKey = key;
}

/* --- describing ---------------------------------------------------------- */

static const char *ckm(ul v, char *b, size_t cap) {
    const char *n = p11_ckm_name(v);
    if (n) return n;
    snprintf(b, cap, "0x%lx", v);
    return b;
}

static const char *cst(const char *prefix, ul v, char *b, size_t cap) {
    const char *n = const_name(prefix, v);
    if (n) return n;
    snprintf(b, cap, "0x%lx", v);
    return b;
}

char *p11_mech_describe(const struct p11_mech *m, char *out, size_t cap) {
    char a[32], b[32], c[32];
    const char *mn = ckm(m->type, c, sizeof c);
    if (!cap) return out;
    if (m->raw) { snprintf(out, cap, "%s, raw parameter of %zu bytes", mn, m->param_len); return out; }
    if (!m->param) { snprintf(out, cap, "%s, no parameter", mn); return out; }
    switch (m->family) {
    case P11_FAM_IV: case P11_FAM_IV_OPT:
        snprintf(out, cap, "%s, IV of %zu bytes", mn, m->param_len);
        break;
    case P11_FAM_GCM: {
        const struct gcm_p *p = m->param;
        snprintf(out, cap, "%s, CK_GCM_PARAMS { iv %lu bytes (%lu bits), aad %lu bytes, tag %lu bits }",
                 mn, p->ulIvLen, p->ulIvBits, p->ulAADLen, p->ulTagBits);
        break;
    }
    case P11_FAM_CCM: {
        const struct ccm_p *p = m->param;
        snprintf(out, cap, "%s, CK_CCM_PARAMS { data %lu bytes, nonce %lu bytes, aad %lu bytes, mac %lu bytes }",
                 mn, p->ulDataLen, p->ulNonceLen, p->ulAADLen, p->ulMACLen);
        break;
    }
    case P11_FAM_CTR: {
        const struct ctr_p *p = m->param;
        snprintf(out, cap, "%s, CK_AES_CTR_PARAMS { counter %lu bits, block of 16 bytes }",
                 mn, p->ulCounterBits);
        break;
    }
    case P11_FAM_CHACHA_POLY: {
        const struct cpoly_p *p = m->param;
        snprintf(out, cap, "%s, CK_SALSA20_CHACHA20_POLY1305_PARAMS { nonce %lu bytes, aad %lu bytes }",
                 mn, p->ulNonceLen, p->ulAADLen);
        break;
    }
    case P11_FAM_PSS: {
        const struct pss_p *p = m->param;
        snprintf(out, cap, "%s, CK_RSA_PKCS_PSS_PARAMS { %s, %s, salt %lu bytes }", mn,
                 ckm(p->hashAlg, a, sizeof a), cst("CKG_", p->mgf, b, sizeof b), p->sLen);
        break;
    }
    case P11_FAM_OAEP: {
        const struct oaep_p *p = m->param;
        snprintf(out, cap, "%s, CK_RSA_PKCS_OAEP_PARAMS { %s, %s, label %lu bytes }", mn,
                 ckm(p->hashAlg, a, sizeof a), cst("CKG_", p->mgf, b, sizeof b), p->ulSourceDataLen);
        break;
    }
    case P11_FAM_ECDH: {
        const struct ecdh_p *p = m->param;
        snprintf(out, cap, "%s, CK_ECDH1_DERIVE_PARAMS { %s, shared %lu bytes, public %lu bytes }", mn,
                 cst("CKD_", p->kdf, a, sizeof a), p->ulSharedDataLen, p->ulPublicDataLen);
        break;
    }
    case P11_FAM_EDDSA: {
        const struct eddsa_p *p = m->param;
        snprintf(out, cap, "%s, CK_EDDSA_PARAMS { ph %s, context %lu bytes }", mn,
                 p->phFlag ? "true" : "false", p->ulContextDataLen);
        break;
    }
    case P11_FAM_SIGN_CTX: {
        const struct ctx_p *p = m->param;
        snprintf(out, cap, "%s, CK_SIGN_ADDITIONAL_CONTEXT { %s, context %lu bytes }", mn,
                 cst("CKH_", p->hedgeVariant, a, sizeof a), p->ulContextLen);
        break;
    }
    case P11_FAM_HKDF: {
        const struct hkdf_p *p = m->param;
        snprintf(out, cap, "%s, CK_HKDF_PARAMS { extract %s, expand %s, %s, %s, salt %lu bytes, "
                 "info %lu bytes }", mn, p->bExtract ? "true" : "false", p->bExpand ? "true" : "false",
                 ckm(p->prfHashMechanism, a, sizeof a), cst("CKF_HKDF_", p->ulSaltType, b, sizeof b),
                 p->ulSaltLen, p->ulInfoLen);
        break;
    }
    case P11_FAM_KMAC: {
        const struct kmac_p *p = m->param;
        snprintf(out, cap, "%s, CK_KMAC_PARAMS { %lu bytes, customization %lu bytes }", mn,
                 p->ulMacLength, p->ulCustomizationStringLen);
        break;
    }
    case P11_FAM_MAC_GENERAL:
        snprintf(out, cap, "%s, CK_MAC_GENERAL_PARAMS { %lu bytes }", mn, *(const ul *)m->param);
        break;
    case P11_FAM_NONE:
    default:
        snprintf(out, cap, "%s, %zu bytes of parameter", mn, m->param_len);
        break;
    }
    return out;
}
