/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * tools/pkiops.c --- the operations of the PKI tools. See tools/pkiops.h.
 *
 *  The messages are the ones the tools printed before this file existed, word
 *  for word: tests/pki_tools_characterize.sh compares the tools' transcripts
 *  before and after, and the move is not done until they are identical.
 * ========================================================================= */
/* clock_gettime, for the call log's timings. Before any include. */
#define _POSIX_C_SOURCE 200809L

#include "pkiops.h"
#include "p11_util.h"
#include "p11_names.h"

#include <openssl/evp.h>
#include <time.h>

/* --- the call log ----------------------------------------------------------
 *
 * Every function of the module's table is replaced, once loaded, by one that
 * calls the original and then reports the call. Installed on every load, for
 * the command-line tools too: with no callback set, a wrapper only calls
 * through, and keeping one path to the module is worth more than the cycles.
 *
 * What a summary may contain is decided here, function by function, and the
 * rule is the module's audit log's: handles, slots, mechanisms, attribute
 * TYPES and byte counts -- never a PIN, its length, or an attribute value.
 * tests/test_pkiops.c logs in with a distinctive PIN and checks that it
 * appears in no record.
 * ------------------------------------------------------------------------- */
static pkiops_call_cb g_log;
static void          *g_log_ctx;

void pkiops_set_call_log(pkiops_call_cb cb, void *ctx) { g_log = cb; g_log_ctx = ctx; }

static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}

P11_PRINTF(4, 5)
static void logcall(const char *fn, CK_RV rv, double t0, const char *fmt, ...) {
    if (!g_log) return;
    struct pkiops_call c;
    c.fn = fn;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(c.args, sizeof c.args, fmt, ap);
    va_end(ap);
    c.rv = (unsigned long)rv;
    c.ms = now_ms() - t0;
    g_log(&c, g_log_ctx);
}

static const char *mech_name(CK_ULONG m, char buf[32]) {
    switch (m) {
    case CKM_COMPOSITE_MLDSA65_ED25519: return "CKM_COMPOSITE_MLDSA65_ED25519";
    case 0x0000UL: return "CKM_RSA_PKCS_KEY_PAIR_GEN";
    case 0x001CUL: return "CKM_ML_DSA_KEY_PAIR_GEN";
    case 0x001DUL: return "CKM_ML_DSA";
    case 0x0040UL: return "CKM_SHA256_RSA_PKCS";
    case 0x0043UL: return "CKM_SHA256_RSA_PKCS_PSS";
    case 0x1040UL: return "CKM_EC_KEY_PAIR_GEN";
    case 0x1044UL: return "CKM_ECDSA_SHA256";
    case 0x1045UL: return "CKM_ECDSA_SHA384";
    case 0x1055UL: return "CKM_EC_EDWARDS_KEY_PAIR_GEN";
    case 0x1057UL: return "CKM_EDDSA";
    case 0x0350UL: return "CKM_GENERIC_SECRET_KEY_GEN";
    case 0x1080UL: return "CKM_AES_KEY_GEN";
    case 0x2109UL: return "CKM_AES_KEY_WRAP";
    default: break;
    }
    /* Everything else the standard names, for expert mode's calls. */
    const char *nm = p11_ckm_name((unsigned long)m);
    if (nm) return nm;
    snprintf(buf, 32, "mechanism 0x%lx", (unsigned long)m);
    return buf;
}

static const char *user_name(CK_ULONG u) {
    return u == CKU_SO ? "CKU_SO" : u == CKU_USER ? "CKU_USER"
         : u == 2 ? "CKU_CONTEXT_SPECIFIC" : "user type ?";
}

/* "CKA_LABEL, CKA_VALUE" -- the types asked for or matched, never values. */
static void attr_types(char *out, size_t cap, const CK_ATTRIBUTE *t, CK_ULONG n) {
    size_t used = 0;
    out[0] = '\0';
    for (CK_ULONG i = 0; i < n && used < cap; i++) {
        const char *nm = t[i].type == CKA_CLASS ? "CKA_CLASS"
                       : t[i].type == CKA_TOKEN ? "CKA_TOKEN"
                       : t[i].type == CKA_LABEL ? "CKA_LABEL"
                       : t[i].type == CKA_VALUE ? "CKA_VALUE"
                       : t[i].type == 0x100UL   ? "CKA_KEY_TYPE"
                       : t[i].type == 0x102UL   ? "CKA_ID"
                       : t[i].type == 0x002UL   ? "CKA_PRIVATE"
                       : t[i].type == 0x104UL   ? "CKA_ENCRYPT"
                       : t[i].type == 0x105UL   ? "CKA_DECRYPT"
                       : t[i].type == 0x106UL   ? "CKA_WRAP"
                       : t[i].type == 0x107UL   ? "CKA_UNWRAP"
                       : t[i].type == 0x161UL   ? "CKA_VALUE_LEN"
                       : t[i].type == 0x162UL   ? "CKA_EXTRACTABLE"
                       : t[i].type == 0x103UL   ? "CKA_SENSITIVE"
                       : t[i].type == 0x108UL   ? "CKA_SIGN"
                       : t[i].type == 0x10AUL   ? "CKA_VERIFY"
                       : t[i].type == 0x120UL   ? "CKA_MODULUS"
                       : t[i].type == 0x121UL   ? "CKA_MODULUS_BITS"
                       : t[i].type == 0x122UL   ? "CKA_PUBLIC_EXPONENT"
                       : t[i].type == 0x180UL   ? "CKA_EC_PARAMS"
                       : t[i].type == 0x181UL   ? "CKA_EC_POINT"
                       : t[i].type == 0x61DUL   ? "CKA_PARAMETER_SET"
                       : t[i].type == 0x40000600UL ? "CKA_ALLOWED_MECHANISMS"
                       : p11_cka_name((unsigned long)t[i].type);
        int w = nm ? snprintf(out + used, cap - used, "%s%s", i ? ", " : "", nm)
                   : snprintf(out + used, cap - used, "%s0x%lx", i ? ", " : "",
                              (unsigned long)t[i].type);
        if (w < 0) break;
        used += (size_t)w;
    }
}

static struct {
    CK_RV (*Initialize)(void*);
    CK_RV (*Finalize)(void*);
    CK_RV (*OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
    CK_RV (*CloseSession)(CK_SESSION_HANDLE);
    CK_RV (*Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
    CK_RV (*GenerateKeyPair)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_ATTRIBUTE*,CK_ULONG,
                              CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*,CK_OBJECT_HANDLE*);
    CK_RV (*FindObjectsInit)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
    CK_RV (*FindObjects)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE*,CK_ULONG,CK_ULONG*);
    CK_RV (*FindObjectsFinal)(CK_SESSION_HANDLE);
    CK_RV (*GetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
    CK_RV (*DigestInit)(CK_SESSION_HANDLE,CK_MECHANISM*);
    CK_RV (*SignInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
    CK_RV (*Sign)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
    CK_RV (*SignUpdate)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
    CK_RV (*SignFinal)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG*);
    CK_RV (*VerifyInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
    CK_RV (*VerifyUpdate)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
    CK_RV (*VerifyFinal)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
    CK_RV (*InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
    CK_RV (*InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
    CK_RV (*GetTokenInfo)(CK_SLOT_ID,void*);
    CK_RV (*GenerateRandom)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
    CK_RV (*GetSlotList)(unsigned char,CK_SLOT_ID*,CK_ULONG*);
    CK_RV (*GetMechanismList)(CK_SLOT_ID,CK_ULONG*,CK_ULONG*);
    CK_RV (*GetMechanismInfo)(CK_SLOT_ID,CK_ULONG,void*);
    CK_RV (*DestroyObject)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE);
    CK_RV (*GenerateKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_ATTRIBUTE*,CK_ULONG,
                         CK_OBJECT_HANDLE*);
    CK_RV (*EncryptInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
    CK_RV (*Encrypt)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
    CK_RV (*DecryptInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
    CK_RV (*Decrypt)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
    CK_RV (*GetInfo)(void*);
    CK_RV (*GetSlotInfo)(CK_SLOT_ID,void*);
    CK_RV (*SetPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG);
    CK_RV (*CloseAllSessions)(CK_SLOT_ID);
    CK_RV (*GetSessionInfo)(CK_SESSION_HANDLE,void*);
    CK_RV (*Logout)(CK_SESSION_HANDLE);
    CK_RV (*CreateObject)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);
    CK_RV (*CopyObject)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG,
                        CK_OBJECT_HANDLE*);
    CK_RV (*GetObjectSize)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ULONG*);
    CK_RV (*SetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
    CK_RV (*Digest)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
    CK_RV (*DigestUpdate)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
    CK_RV (*DigestFinal)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG*);
    CK_RV (*EncryptUpdate)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
    CK_RV (*EncryptFinal)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG*);
    CK_RV (*DecryptUpdate)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
    CK_RV (*DecryptFinal)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG*);
    CK_RV (*Verify)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG);
    CK_RV (*SignRecoverInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
    CK_RV (*SignRecover)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
    CK_RV (*VerifyRecoverInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
    CK_RV (*VerifyRecover)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
    CK_RV (*WrapKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE,CK_OBJECT_HANDLE,
                     CK_BYTE*,CK_ULONG*);
    CK_RV (*UnwrapKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE,CK_BYTE*,CK_ULONG,
                       CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);
    CK_RV (*DeriveKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,
                       CK_ULONG,CK_OBJECT_HANDLE*);
} real;

static CK_RV w_Initialize(void *a) {
    double t = now_ms(); CK_RV rv = real.Initialize(a);
    logcall("C_Initialize", rv, t, "%s", "");
    return rv;
}
static CK_RV w_Finalize(void *a) {
    double t = now_ms(); CK_RV rv = real.Finalize(a);
    logcall("C_Finalize", rv, t, "%s", "");
    return rv;
}
static CK_RV w_OpenSession(CK_SLOT_ID sl, CK_FLAGS f, void *app, void *nfy, CK_SESSION_HANDLE *s) {
    double t = now_ms(); CK_RV rv = real.OpenSession(sl, f, app, nfy, s);
    logcall("C_OpenSession", rv, t, "slot %lu, flags 0x%lx -> session %lu",
            (unsigned long)sl, (unsigned long)f, rv == CKR_OK && s ? (unsigned long)*s : 0UL);
    return rv;
}
static CK_RV w_CloseSession(CK_SESSION_HANDLE s) {
    double t = now_ms(); CK_RV rv = real.CloseSession(s);
    logcall("C_CloseSession", rv, t, "session %lu", (unsigned long)s);
    return rv;
}
static CK_RV w_Login(CK_SESSION_HANDLE s, CK_ULONG u, CK_BYTE *pin, CK_ULONG n) {
    double t = now_ms(); CK_RV rv = real.Login(s, u, pin, n);
    logcall("C_Login", rv, t, "session %lu, %s, PIN not shown", (unsigned long)s, user_name(u));
    return rv;
}
static CK_RV w_GenerateKeyPair(CK_SESSION_HANDLE s, CK_MECHANISM *m,
                               CK_ATTRIBUTE *pt, CK_ULONG pn, CK_ATTRIBUTE *kt, CK_ULONG kn,
                               CK_OBJECT_HANDLE *hp, CK_OBJECT_HANDLE *hk) {
    double t = now_ms(); CK_RV rv = real.GenerateKeyPair(s, m, pt, pn, kt, kn, hp, hk);
    char mb[32];
    logcall("C_GenerateKeyPair", rv, t, "session %lu, %s -> public %lu, private %lu",
            (unsigned long)s, m ? mech_name(m->mechanism, mb) : "no mechanism",
            rv == CKR_OK && hp ? (unsigned long)*hp : 0UL,
            rv == CKR_OK && hk ? (unsigned long)*hk : 0UL);
    return rv;
}
static CK_RV w_FindObjectsInit(CK_SESSION_HANDLE s, CK_ATTRIBUTE *tp, CK_ULONG n) {
    double t = now_ms(); CK_RV rv = real.FindObjectsInit(s, tp, n);
    char ty[120]; attr_types(ty, sizeof ty, tp, n);
    logcall("C_FindObjectsInit", rv, t, "session %lu, matching %s", (unsigned long)s, n ? ty : "anything");
    return rv;
}
static CK_RV w_FindObjects(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE *h, CK_ULONG max, CK_ULONG *n) {
    double t = now_ms(); CK_RV rv = real.FindObjects(s, h, max, n);
    logcall("C_FindObjects", rv, t, "session %lu, up to %lu -> %lu found", (unsigned long)s,
            (unsigned long)max, rv == CKR_OK && n ? (unsigned long)*n : 0UL);
    return rv;
}
static CK_RV w_FindObjectsFinal(CK_SESSION_HANDLE s) {
    double t = now_ms(); CK_RV rv = real.FindObjectsFinal(s);
    logcall("C_FindObjectsFinal", rv, t, "session %lu", (unsigned long)s);
    return rv;
}
static CK_RV w_GetAttributeValue(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE o, CK_ATTRIBUTE *tp, CK_ULONG n) {
    double t = now_ms(); CK_RV rv = real.GetAttributeValue(s, o, tp, n);
    char ty[120]; attr_types(ty, sizeof ty, tp, n);
    logcall("C_GetAttributeValue", rv, t, "session %lu, object %lu, %s, values not shown",
            (unsigned long)s, (unsigned long)o, ty);
    return rv;
}
static CK_RV w_DestroyObject(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE o) {
    double t = now_ms(); CK_RV rv = real.DestroyObject(s, o);
    logcall("C_DestroyObject", rv, t, "session %lu, object %lu", (unsigned long)s, (unsigned long)o);
    return rv;
}
static CK_RV w_GenerateKey(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_ATTRIBUTE *t,
                           CK_ULONG n, CK_OBJECT_HANDLE *k) {
    double t0 = now_ms(); CK_RV rv = real.GenerateKey(s, m, t, n, k);
    char mb[32], ty[200]; attr_types(ty, sizeof ty, t, n);
    logcall("C_GenerateKey", rv, t0, "session %lu, %s, template %s -> key %lu",
            (unsigned long)s, m ? mech_name(m->mechanism, mb) : "no mechanism", ty,
            rv == CKR_OK && k ? (unsigned long)*k : 0UL);
    return rv;
}
/* The cipher calls: mechanism and key, byte counts in and out. Never a byte
 * of data -- here the data is a content key. */
static CK_RV w_EncryptInit(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE k) {
    double t = now_ms(); CK_RV rv = real.EncryptInit(s, m, k);
    char mb[32];
    logcall("C_EncryptInit", rv, t, "session %lu, %s, key %lu", (unsigned long)s,
            m ? mech_name(m->mechanism, mb) : "no mechanism", (unsigned long)k);
    return rv;
}
static CK_RV w_Encrypt(CK_SESSION_HANDLE s, CK_BYTE *in, CK_ULONG n, CK_BYTE *out, CK_ULONG *on) {
    double t = now_ms(); CK_RV rv = real.Encrypt(s, in, n, out, on);
    logcall("C_Encrypt", rv, t, "session %lu, %lu bytes in -> %lu out%s, not shown", (unsigned long)s,
            (unsigned long)n, rv == CKR_OK && on ? (unsigned long)*on : 0UL, out ? "" : " (size)");
    return rv;
}
static CK_RV w_DecryptInit(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE k) {
    double t = now_ms(); CK_RV rv = real.DecryptInit(s, m, k);
    char mb[32];
    logcall("C_DecryptInit", rv, t, "session %lu, %s, key %lu", (unsigned long)s,
            m ? mech_name(m->mechanism, mb) : "no mechanism", (unsigned long)k);
    return rv;
}
static CK_RV w_Decrypt(CK_SESSION_HANDLE s, CK_BYTE *in, CK_ULONG n, CK_BYTE *out, CK_ULONG *on) {
    double t = now_ms(); CK_RV rv = real.Decrypt(s, in, n, out, on);
    logcall("C_Decrypt", rv, t, "session %lu, %lu bytes in -> %lu out%s, not shown", (unsigned long)s,
            (unsigned long)n, rv == CKR_OK && on ? (unsigned long)*on : 0UL, out ? "" : " (size)");
    return rv;
}
static CK_RV w_DigestInit(CK_SESSION_HANDLE s, CK_MECHANISM *m) {
    double t = now_ms(); CK_RV rv = real.DigestInit(s, m);
    char mb[32];
    logcall("C_DigestInit", rv, t, "session %lu, %s", (unsigned long)s,
            m ? mech_name(m->mechanism, mb) : "no mechanism");
    return rv;
}
static CK_RV w_SignInit(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE k) {
    double t = now_ms(); CK_RV rv = real.SignInit(s, m, k);
    char mb[32];
    logcall("C_SignInit", rv, t, "session %lu, %s, key %lu", (unsigned long)s,
            m ? mech_name(m->mechanism, mb) : "no mechanism", (unsigned long)k);
    return rv;
}
static CK_RV w_Sign(CK_SESSION_HANDLE s, CK_BYTE *d, CK_ULONG dn, CK_BYTE *sig, CK_ULONG *sn) {
    double t = now_ms(); CK_RV rv = real.Sign(s, d, dn, sig, sn);
    logcall("C_Sign", rv, t, "session %lu, %lu bytes in -> %lu bytes%s", (unsigned long)s,
            (unsigned long)dn, sn ? (unsigned long)*sn : 0UL, sig ? "" : " (size query)");
    return rv;
}
static CK_RV w_SignUpdate(CK_SESSION_HANDLE s, CK_BYTE *d, CK_ULONG dn) {
    double t = now_ms(); CK_RV rv = real.SignUpdate(s, d, dn);
    logcall("C_SignUpdate", rv, t, "session %lu, %lu bytes", (unsigned long)s, (unsigned long)dn);
    return rv;
}
static CK_RV w_SignFinal(CK_SESSION_HANDLE s, CK_BYTE *sig, CK_ULONG *sn) {
    double t = now_ms(); CK_RV rv = real.SignFinal(s, sig, sn);
    logcall("C_SignFinal", rv, t, "session %lu -> %lu bytes%s", (unsigned long)s,
            sn ? (unsigned long)*sn : 0UL, sig ? "" : " (size query)");
    return rv;
}
static CK_RV w_VerifyInit(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE k) {
    double t = now_ms(); CK_RV rv = real.VerifyInit(s, m, k);
    char mb[32];
    logcall("C_VerifyInit", rv, t, "session %lu, %s, key %lu", (unsigned long)s,
            m ? mech_name(m->mechanism, mb) : "no mechanism", (unsigned long)k);
    return rv;
}
static CK_RV w_VerifyUpdate(CK_SESSION_HANDLE s, CK_BYTE *d, CK_ULONG dn) {
    double t = now_ms(); CK_RV rv = real.VerifyUpdate(s, d, dn);
    logcall("C_VerifyUpdate", rv, t, "session %lu, %lu bytes", (unsigned long)s, (unsigned long)dn);
    return rv;
}
static CK_RV w_VerifyFinal(CK_SESSION_HANDLE s, CK_BYTE *sig, CK_ULONG sn) {
    double t = now_ms(); CK_RV rv = real.VerifyFinal(s, sig, sn);
    logcall("C_VerifyFinal", rv, t, "session %lu, %lu-byte signature", (unsigned long)s, (unsigned long)sn);
    return rv;
}
static CK_RV w_InitToken(CK_SLOT_ID sl, CK_BYTE *pin, CK_ULONG n, CK_BYTE *label) {
    double t = now_ms(); CK_RV rv = real.InitToken(sl, pin, n, label);
    logcall("C_InitToken", rv, t, "slot %lu, SO PIN not shown", (unsigned long)sl);
    return rv;
}
static CK_RV w_InitPIN(CK_SESSION_HANDLE s, CK_BYTE *pin, CK_ULONG n) {
    double t = now_ms(); CK_RV rv = real.InitPIN(s, pin, n);
    logcall("C_InitPIN", rv, t, "session %lu, PIN not shown", (unsigned long)s);
    return rv;
}
static CK_RV w_GetTokenInfo(CK_SLOT_ID sl, void *ti) {
    double t = now_ms(); CK_RV rv = real.GetTokenInfo(sl, ti);
    logcall("C_GetTokenInfo", rv, t, "slot %lu", (unsigned long)sl);
    return rv;
}
static CK_RV w_GenerateRandom(CK_SESSION_HANDLE s, CK_BYTE *out, CK_ULONG n) {
    double t = now_ms(); CK_RV rv = real.GenerateRandom(s, out, n);
    logcall("C_GenerateRandom", rv, t, "session %lu, %lu bytes, not shown", (unsigned long)s, (unsigned long)n);
    return rv;
}
static CK_RV w_GetSlotList(unsigned char present, CK_SLOT_ID *ids, CK_ULONG *n) {
    double t = now_ms(); CK_RV rv = real.GetSlotList(present, ids, n);
    logcall("C_GetSlotList", rv, t, "%s -> %lu%s", present ? "with a token" : "all slots",
            rv == CKR_OK && n ? (unsigned long)*n : 0UL, ids ? "" : " (count)");
    return rv;
}
static CK_RV w_GetMechanismList(CK_SLOT_ID sl, CK_ULONG *list, CK_ULONG *n) {
    double t = now_ms(); CK_RV rv = real.GetMechanismList(sl, list, n);
    logcall("C_GetMechanismList", rv, t, "slot %lu -> %lu%s", (unsigned long)sl,
            rv == CKR_OK && n ? (unsigned long)*n : 0UL, list ? "" : " (count)");
    return rv;
}
static CK_RV w_GetMechanismInfo(CK_SLOT_ID sl, CK_ULONG m, void *info) {
    double t = now_ms(); CK_RV rv = real.GetMechanismInfo(sl, m, info);
    char mb[32];
    logcall("C_GetMechanismInfo", rv, t, "slot %lu, %s", (unsigned long)sl, mech_name(m, mb));
    return rv;
}

/* Expert mode's (docs/fhsm-gui-expert-plan.md, stage 1). */
static CK_RV w_GetInfo(void *i) {
    double t = now_ms(); CK_RV rv = real.GetInfo(i);
    logcall("C_GetInfo", rv, t, "%s", "");
    return rv;
}
static CK_RV w_GetSlotInfo(CK_SLOT_ID sl, void *i) {
    double t = now_ms(); CK_RV rv = real.GetSlotInfo(sl, i);
    logcall("C_GetSlotInfo", rv, t, "slot %lu", (unsigned long)sl);
    return rv;
}
static CK_RV w_SetPIN(CK_SESSION_HANDLE s, CK_BYTE *o, CK_ULONG on, CK_BYTE *n, CK_ULONG nn) {
    double t = now_ms(); CK_RV rv = real.SetPIN(s, o, on, n, nn);
    logcall("C_SetPIN", rv, t, "session %lu, PINs not shown", (unsigned long)s);
    return rv;
}
static CK_RV w_CloseAllSessions(CK_SLOT_ID sl) {
    double t = now_ms(); CK_RV rv = real.CloseAllSessions(sl);
    logcall("C_CloseAllSessions", rv, t, "slot %lu", (unsigned long)sl);
    return rv;
}
static CK_RV w_GetSessionInfo(CK_SESSION_HANDLE s, void *i) {
    double t = now_ms(); CK_RV rv = real.GetSessionInfo(s, i);
    logcall("C_GetSessionInfo", rv, t, "session %lu", (unsigned long)s);
    return rv;
}
static CK_RV w_Logout(CK_SESSION_HANDLE s) {
    double t = now_ms(); CK_RV rv = real.Logout(s);
    logcall("C_Logout", rv, t, "session %lu", (unsigned long)s);
    return rv;
}

/* Stage 2: objects. The types go to the log, never a value. */
static CK_RV w_CreateObject(CK_SESSION_HANDLE s, CK_ATTRIBUTE *tp, CK_ULONG n, CK_OBJECT_HANDLE *o) {
    double t = now_ms(); CK_RV rv = real.CreateObject(s, tp, n, o);
    char ty[200]; attr_types(ty, sizeof ty, tp, n);
    logcall("C_CreateObject", rv, t, "session %lu, %s, values not shown -> object %lu",
            (unsigned long)s, n ? ty : "no attributes",
            rv == CKR_OK && o ? (unsigned long)*o : 0UL);
    return rv;
}
static CK_RV w_CopyObject(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE src, CK_ATTRIBUTE *tp, CK_ULONG n,
                          CK_OBJECT_HANDLE *o) {
    double t = now_ms(); CK_RV rv = real.CopyObject(s, src, tp, n, o);
    char ty[200]; attr_types(ty, sizeof ty, tp, n);
    logcall("C_CopyObject", rv, t, "session %lu, object %lu, %s, values not shown -> object %lu",
            (unsigned long)s, (unsigned long)src, n ? ty : "no attributes",
            rv == CKR_OK && o ? (unsigned long)*o : 0UL);
    return rv;
}
static CK_RV w_GetObjectSize(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE o, CK_ULONG *sz) {
    double t = now_ms(); CK_RV rv = real.GetObjectSize(s, o, sz);
    logcall("C_GetObjectSize", rv, t, "session %lu, object %lu", (unsigned long)s, (unsigned long)o);
    return rv;
}
static CK_RV w_SetAttributeValue(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE o, CK_ATTRIBUTE *tp, CK_ULONG n) {
    double t = now_ms(); CK_RV rv = real.SetAttributeValue(s, o, tp, n);
    char ty[200]; attr_types(ty, sizeof ty, tp, n);
    logcall("C_SetAttributeValue", rv, t, "session %lu, object %lu, %s, values not shown",
            (unsigned long)s, (unsigned long)o, ty);
    return rv;
}

/* Stage 3: operations. Mechanism, key, byte counts -- never a byte of data,
 * which here is anything: a plaintext, a key being wrapped, a secret. */
#define OUT_N(rv, on) ((rv) == CKR_OK && (on) ? (unsigned long)*(on) : 0UL)
static CK_RV w_Digest(CK_SESSION_HANDLE s, CK_BYTE *in, CK_ULONG n, CK_BYTE *out, CK_ULONG *on) {
    double t = now_ms(); CK_RV rv = real.Digest(s, in, n, out, on);
    logcall("C_Digest", rv, t, "session %lu, %lu bytes in -> %lu out%s", (unsigned long)s,
            (unsigned long)n, OUT_N(rv, on), out ? "" : " (size)");
    return rv;
}
static CK_RV w_DigestUpdate(CK_SESSION_HANDLE s, CK_BYTE *in, CK_ULONG n) {
    double t = now_ms(); CK_RV rv = real.DigestUpdate(s, in, n);
    logcall("C_DigestUpdate", rv, t, "session %lu, %lu bytes", (unsigned long)s, (unsigned long)n);
    return rv;
}
static CK_RV w_DigestFinal(CK_SESSION_HANDLE s, CK_BYTE *out, CK_ULONG *on) {
    double t = now_ms(); CK_RV rv = real.DigestFinal(s, out, on);
    logcall("C_DigestFinal", rv, t, "session %lu -> %lu bytes%s", (unsigned long)s, OUT_N(rv, on),
            out ? "" : " (size)");
    return rv;
}
static CK_RV w_EncryptUpdate(CK_SESSION_HANDLE s, CK_BYTE *in, CK_ULONG n, CK_BYTE *out, CK_ULONG *on) {
    double t = now_ms(); CK_RV rv = real.EncryptUpdate(s, in, n, out, on);
    logcall("C_EncryptUpdate", rv, t, "session %lu, %lu bytes in -> %lu out, not shown", (unsigned long)s,
            (unsigned long)n, OUT_N(rv, on));
    return rv;
}
static CK_RV w_EncryptFinal(CK_SESSION_HANDLE s, CK_BYTE *out, CK_ULONG *on) {
    double t = now_ms(); CK_RV rv = real.EncryptFinal(s, out, on);
    logcall("C_EncryptFinal", rv, t, "session %lu -> %lu bytes, not shown", (unsigned long)s, OUT_N(rv, on));
    return rv;
}
static CK_RV w_DecryptUpdate(CK_SESSION_HANDLE s, CK_BYTE *in, CK_ULONG n, CK_BYTE *out, CK_ULONG *on) {
    double t = now_ms(); CK_RV rv = real.DecryptUpdate(s, in, n, out, on);
    logcall("C_DecryptUpdate", rv, t, "session %lu, %lu bytes in -> %lu out, not shown", (unsigned long)s,
            (unsigned long)n, OUT_N(rv, on));
    return rv;
}
static CK_RV w_DecryptFinal(CK_SESSION_HANDLE s, CK_BYTE *out, CK_ULONG *on) {
    double t = now_ms(); CK_RV rv = real.DecryptFinal(s, out, on);
    logcall("C_DecryptFinal", rv, t, "session %lu -> %lu bytes, not shown", (unsigned long)s, OUT_N(rv, on));
    return rv;
}
static CK_RV w_Verify(CK_SESSION_HANDLE s, CK_BYTE *d, CK_ULONG dn, CK_BYTE *sig, CK_ULONG sn) {
    double t = now_ms(); CK_RV rv = real.Verify(s, d, dn, sig, sn);
    logcall("C_Verify", rv, t, "session %lu, %lu bytes, signature of %lu", (unsigned long)s,
            (unsigned long)dn, (unsigned long)sn);
    return rv;
}
static CK_RV w_SignRecoverInit(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE k) {
    double t = now_ms(); CK_RV rv = real.SignRecoverInit(s, m, k);
    char mb[32];
    logcall("C_SignRecoverInit", rv, t, "session %lu, %s, key %lu", (unsigned long)s,
            m ? mech_name(m->mechanism, mb) : "no mechanism", (unsigned long)k);
    return rv;
}
static CK_RV w_SignRecover(CK_SESSION_HANDLE s, CK_BYTE *d, CK_ULONG dn, CK_BYTE *sig, CK_ULONG *sn) {
    double t = now_ms(); CK_RV rv = real.SignRecover(s, d, dn, sig, sn);
    logcall("C_SignRecover", rv, t, "session %lu, %lu bytes -> %lu%s", (unsigned long)s,
            (unsigned long)dn, OUT_N(rv, sn), sig ? "" : " (size)");
    return rv;
}
static CK_RV w_VerifyRecoverInit(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE k) {
    double t = now_ms(); CK_RV rv = real.VerifyRecoverInit(s, m, k);
    char mb[32];
    logcall("C_VerifyRecoverInit", rv, t, "session %lu, %s, key %lu", (unsigned long)s,
            m ? mech_name(m->mechanism, mb) : "no mechanism", (unsigned long)k);
    return rv;
}
static CK_RV w_VerifyRecover(CK_SESSION_HANDLE s, CK_BYTE *sig, CK_ULONG sn, CK_BYTE *d, CK_ULONG *dn) {
    double t = now_ms(); CK_RV rv = real.VerifyRecover(s, sig, sn, d, dn);
    logcall("C_VerifyRecover", rv, t, "session %lu, signature of %lu -> %lu bytes, not shown%s",
            (unsigned long)s, (unsigned long)sn, OUT_N(rv, dn), d ? "" : " (size)");
    return rv;
}
static CK_RV w_WrapKey(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE wk, CK_OBJECT_HANDLE k,
                       CK_BYTE *out, CK_ULONG *on) {
    double t = now_ms(); CK_RV rv = real.WrapKey(s, m, wk, k, out, on);
    char mb[32];
    logcall("C_WrapKey", rv, t, "session %lu, %s, wrapping key %lu, key %lu -> %lu bytes, not shown%s",
            (unsigned long)s, m ? mech_name(m->mechanism, mb) : "no mechanism", (unsigned long)wk,
            (unsigned long)k, OUT_N(rv, on), out ? "" : " (size)");
    return rv;
}
static CK_RV w_UnwrapKey(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE uk, CK_BYTE *w,
                         CK_ULONG wn, CK_ATTRIBUTE *tp, CK_ULONG n, CK_OBJECT_HANDLE *k) {
    double t = now_ms(); CK_RV rv = real.UnwrapKey(s, m, uk, w, wn, tp, n, k);
    char mb[32], ty[200]; attr_types(ty, sizeof ty, tp, n);
    logcall("C_UnwrapKey", rv, t, "session %lu, %s, unwrapping key %lu, %lu bytes, %s -> key %lu",
            (unsigned long)s, m ? mech_name(m->mechanism, mb) : "no mechanism", (unsigned long)uk,
            (unsigned long)wn, n ? ty : "no attributes", OUT_N(rv, k));
    return rv;
}
static CK_RV w_DeriveKey(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE base, CK_ATTRIBUTE *tp,
                         CK_ULONG n, CK_OBJECT_HANDLE *k) {
    double t = now_ms(); CK_RV rv = real.DeriveKey(s, m, base, tp, n, k);
    char mb[32], ty[200]; attr_types(ty, sizeof ty, tp, n);
    logcall("C_DeriveKey", rv, t, "session %lu, %s, base key %lu, %s -> key %lu", (unsigned long)s,
            m ? mech_name(m->mechanism, mb) : "no mechanism", (unsigned long)base,
            n ? ty : "no attributes", OUT_N(rv, k));
    return rv;
}
#undef OUT_N

/* Swap every function the module gave for its wrapper. A function the module
 * left unset (the non-conforming load path does not fetch the mechanism
 * queries) stays unset rather than becoming a wrapper around NULL. */
static void install_wrappers(void) {
    #define W(f) do { real.f = p11.f; if (p11.f) p11.f = w_##f; } while (0)
    W(Initialize); W(Finalize); W(OpenSession); W(CloseSession); W(Login);
    W(GenerateKeyPair); W(FindObjectsInit); W(FindObjects); W(FindObjectsFinal);
    W(GetAttributeValue); W(DigestInit); W(SignInit); W(Sign); W(SignUpdate);
    W(SignFinal); W(VerifyInit); W(VerifyUpdate); W(VerifyFinal); W(InitToken);
    W(InitPIN); W(GetTokenInfo); W(GenerateRandom); W(GetSlotList);
    W(GetMechanismList); W(GetMechanismInfo); W(DestroyObject); W(GenerateKey);
    W(EncryptInit); W(Encrypt); W(DecryptInit); W(Decrypt);
    W(GetInfo); W(GetSlotInfo); W(SetPIN); W(CloseAllSessions);
    W(GetSessionInfo); W(Logout);
    W(CreateObject); W(CopyObject); W(GetObjectSize); W(SetAttributeValue);
    W(Digest); W(DigestUpdate); W(DigestFinal); W(EncryptUpdate); W(EncryptFinal);
    W(DecryptUpdate); W(DecryptFinal); W(Verify); W(SignRecoverInit); W(SignRecover);
    W(VerifyRecoverInit); W(VerifyRecover); W(WrapKey); W(UnwrapKey); W(DeriveKey);
    #undef W
}

/* --- the module ----------------------------------------------------------- */

static int g_initialised;

int pkiops_load(const char *module, struct p11_err *e) {
    /* Whatever was loaded before is finalised and forgotten first, and a load
     * that fails part way leaves nothing behind: either way the next call
     * starts from an empty table. */
    pkiops_unload();
    if (p11_load_module_e(module, e)) { pkiops_unload(); return e->code; }
    install_wrappers();
    CK_RV rv = p11.Initialize(NULL);
    if (rv != CKR_OK) {
        pkiops_unload();
        return p11_fail(e, 2, "C_Initialize failed (0x%lx)\n", (unsigned long)rv);
    }
    g_initialised = 1;
    return 0;
}

int pkiops_open(const char *module, long want, enum pkiops_slot_intent intent,
                pkiops_handle *slot, struct p11_err *e) {
    if (pkiops_load(module, e)) return e->code;
    enum p11_slot_intent i = intent == PKIOPS_SLOT_FOR_INIT ? P11_SLOT_FOR_INIT
                           : intent == PKIOPS_SLOT_ANY      ? P11_SLOT_ANY
                           :                                  P11_SLOT_WITH_TOKEN;
    CK_SLOT_ID sid = 0;
    if (p11_resolve_slot_e(want, i, &sid, e)) { pkiops_close(); return e->code; }
    *slot = (pkiops_handle)sid;
    return 0;
}

void pkiops_close(void) {
    if (g_initialised) { p11.Finalize(NULL); g_initialised = 0; }
}

void pkiops_unload(void) {
    pkiops_close();
    /* Not dlclose'd -- see pkiops.h. Forgetting the table is what makes the
     * next pkiops_load start from nothing. */
    memset(&p11,  0, sizeof p11);
    memset(&real, 0, sizeof real);
}

int pkiops_parse_slot(const char *text, long *out, struct p11_err *e) {
    char *end = NULL;
    errno = 0;
    long v = strtol(text, &end, 10);
    if (errno || !*text || *end || v < 0)
        return p11_fail(e, 1, "--slot %s is not a slot identifier.\n", text);
    *out = v;
    return 0;
}

/* --- token state ---------------------------------------------------------- */

#define CKF_USER_PIN_INITIALIZED  0x00000008UL
#define CKF_TOKEN_INITIALIZED     0x00000400UL
#define CKF_USER_PIN_LOCKED       0x00040000UL
#define CKF_SO_PIN_LOCKED         0x00400000UL

/* CK_TOKEN_INFO, PKCS#11 v3.2 §C.6.3. Declared here rather than pulled from a
 * header so the operations stay usable against any module, not only this one. */
struct tok_info {
    unsigned char label[32], manufacturerID[32], model[16], serialNumber[16];
    CK_ULONG flags;
    CK_ULONG ulMaxSessionCount, ulSessionCount;
    CK_ULONG ulMaxRwSessionCount, ulRwSessionCount;
    CK_ULONG ulMaxPinLen, ulMinPinLen;
    CK_ULONG ulTotalPublicMemory, ulFreePublicMemory;
    CK_ULONG ulTotalPrivateMemory, ulFreePrivateMemory;
    unsigned char hardwareVersion[2], firmwareVersion[2], utcTime[16];
};

/* PKCS#11 fixed-width fields are space-padded, not NUL-terminated. */
static void field(char *out, const unsigned char *f, size_t n) {
    while (n && (f[n-1] == ' ' || f[n-1] == '\0')) n--;
    memcpy(out, f, n);
    out[n] = '\0';
}

int pkiops_token_info(pkiops_handle slot, struct pkiops_token_info *out,
                      struct p11_err *e) {
    struct tok_info ti;
    memset(&ti, 0, sizeof ti);
    CK_RV rv = p11.GetTokenInfo((CK_SLOT_ID)slot, &ti);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_GetTokenInfo failed (0x%lx)\n", (unsigned long)rv);
    field(out->label,        ti.label,          sizeof ti.label);
    field(out->manufacturer, ti.manufacturerID, sizeof ti.manufacturerID);
    field(out->model,        ti.model,          sizeof ti.model);
    field(out->serial,       ti.serialNumber,   sizeof ti.serialNumber);
    out->initialised     = (ti.flags & CKF_TOKEN_INITIALIZED)    != 0;
    out->user_pin_set    = (ti.flags & CKF_USER_PIN_INITIALIZED) != 0;
    out->so_pin_locked   = (ti.flags & CKF_SO_PIN_LOCKED)        != 0;
    out->user_pin_locked = (ti.flags & CKF_USER_PIN_LOCKED)      != 0;
    out->min_pin = (unsigned long)ti.ulMinPinLen;
    out->max_pin = (unsigned long)ti.ulMaxPinLen;
    return 0;
}

int pkiops_token_init(pkiops_handle slot,
                      const uint8_t *so_pin, size_t so_len,
                      const uint8_t *user_pin, size_t user_len,
                      const char *label, struct p11_err *e) {
    /* PKCS#11 labels are space-padded to exactly 32 bytes, not NUL-terminated.
     * Passing a short C string here made C_InitToken read past the end once
     * already (see tests/test_attributes). */
    size_t ln = strlen(label);
    if (ln > 32) return p11_fail(e, 1, "the token label is at most 32 bytes\n");
    CK_BYTE lbl[32];
    memset(lbl, ' ', sizeof lbl);
    memcpy(lbl, label, ln);

    CK_RV rv = p11.InitToken((CK_SLOT_ID)slot, (CK_BYTE*)(uintptr_t)so_pin,
                             (CK_ULONG)so_len, lbl);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_InitToken failed (0x%lx)\n", (unsigned long)rv);

    CK_SESSION_HANDLE s = 0;
    rv = p11.OpenSession((CK_SLOT_ID)slot, CKF_RW, NULL, NULL, &s);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_OpenSession failed (0x%lx)\n", (unsigned long)rv);
    rv = p11.Login(s, CKU_SO, (CK_BYTE*)(uintptr_t)so_pin, (CK_ULONG)so_len);
    if (rv != CKR_OK) {
        p11.CloseSession(s);
        return p11_fail(e, 2, "C_Login (SO) failed (0x%lx)\n", (unsigned long)rv);
    }
    rv = p11.InitPIN(s, (CK_BYTE*)(uintptr_t)user_pin, (CK_ULONG)user_len);
    if (rv != CKR_OK) {
        p11.CloseSession(s);
        return p11_fail(e, 2, "C_InitPIN failed (0x%lx)\n", (unsigned long)rv);
    }
    p11.CloseSession(s);
    return 0;
}

/* --- sessions ------------------------------------------------------------- */

int pkiops_session_user(pkiops_handle slot, const uint8_t *pin, size_t pin_len,
                        pkiops_handle *session, struct p11_err *e) {
    CK_SESSION_HANDLE s = 0;
    CK_RV rv = p11.OpenSession((CK_SLOT_ID)slot, CKF_RW, NULL, NULL, &s);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_OpenSession failed (0x%lx)\n", (unsigned long)rv);
    rv = p11.Login(s, CKU_USER, (CK_BYTE*)(uintptr_t)pin, (CK_ULONG)pin_len);
    if (rv != CKR_OK) {
        p11.CloseSession(s);
        return p11_fail(e, 2, "C_Login failed (0x%lx)\n", (unsigned long)rv);
    }
    *session = (pkiops_handle)s;
    return 0;
}

void pkiops_session_close(pkiops_handle session) {
    p11.CloseSession((CK_SESSION_HANDLE)session);
}

/* --- algorithms ------------------------------------------------------------
 *
 * docs/classic-algorithms-plan.md stage 2. Chosen once, when the key pair is
 * generated; read off the key afterwards. The table is the one place that
 * ties a name the operator types to a key type, a signing mechanism, an X.509
 * algorithm and a CMS digest.
 * ------------------------------------------------------------------------- */
#include "fhsm_pki.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/param_build.h>
#include <openssl/x509.h>

#define CKA_KEY_TYPE_           0x00000100UL
#define CKA_SENSITIVE_          0x00000103UL
#define CKA_SIGN_               0x00000108UL
#define CKA_VERIFY_             0x0000010AUL
#define CKA_MODULUS_            0x00000120UL
#define CKA_MODULUS_BITS_       0x00000121UL
#define CKA_PUBLIC_EXPONENT_    0x00000122UL
#define CKA_EC_PARAMS_          0x00000180UL
#define CKA_EC_POINT_           0x00000181UL
#define CKA_PARAMETER_SET_      0x0000061DUL
#define CKA_ALLOWED_MECHANISMS_ 0x40000600UL

#define CKK_RSA_        0x00000000UL
#define CKK_EC_         0x00000003UL
#define CKK_EC_EDWARDS_ 0x00000040UL
#define CKK_ML_DSA_     0x0000004AUL
#define CKK_COMPOSITE_  0x80004202UL

#define CKM_SHA256_     0x00000250UL
#define CKG_MGF1_SHA256_ 0x00000002UL

static const struct alginfo {
    const char       *name;
    fhsm_pki_sigalg_t sig;
    CK_ULONG          keytype;
    CK_ULONG          keygen;     /* key-pair generation mechanism */
    CK_ULONG          mech;       /* signing mechanism */
    const char       *digest;     /* the CMS digest */
    size_t            ecdsa_half; /* r and s length; 0 if not ECDSA */
} ALG[PKIOPS_ALG_COUNT] = {
    [PKIOPS_ALG_COMPOSITE]  = { "composite",  FHSM_PKI_SIG_COMPOSITE_MLDSA65_ED25519,
                                CKK_COMPOSITE_, CKM_COMPOSITE_MLDSA65_ED25519,
                                CKM_COMPOSITE_MLDSA65_ED25519, "SHA512", 0 },
    [PKIOPS_ALG_ECDSA_P256] = { "ecdsa-p256", FHSM_PKI_SIG_ECDSA_SHA256,
                                CKK_EC_, 0x1040UL, 0x1044UL, "SHA256", 32 },
    [PKIOPS_ALG_ECDSA_P384] = { "ecdsa-p384", FHSM_PKI_SIG_ECDSA_SHA384,
                                CKK_EC_, 0x1040UL, 0x1045UL, "SHA384", 48 },
    [PKIOPS_ALG_RSA_PSS]    = { "rsa-pss",    FHSM_PKI_SIG_RSA_PSS_SHA256,
                                CKK_RSA_, 0x0000UL, 0x0043UL, "SHA256", 0 },
    [PKIOPS_ALG_RSA_PKCS1]  = { "rsa-pkcs1",  FHSM_PKI_SIG_RSA_PKCS1_SHA256,
                                CKK_RSA_, 0x0000UL, 0x0040UL, "SHA256", 0 },
    [PKIOPS_ALG_ED25519]    = { "ed25519",    FHSM_PKI_SIG_ED25519,
                                CKK_EC_EDWARDS_, 0x1055UL, 0x1057UL, "SHA512", 0 },
    [PKIOPS_ALG_MLDSA44]    = { "ml-dsa-44",  FHSM_PKI_SIG_MLDSA44,
                                CKK_ML_DSA_, 0x001CUL, 0x001DUL, "SHA512", 0 },
    [PKIOPS_ALG_MLDSA65]    = { "ml-dsa-65",  FHSM_PKI_SIG_MLDSA65,
                                CKK_ML_DSA_, 0x001CUL, 0x001DUL, "SHA512", 0 },
    [PKIOPS_ALG_MLDSA87]    = { "ml-dsa-87",  FHSM_PKI_SIG_MLDSA87,
                                CKK_ML_DSA_, 0x001CUL, 0x001DUL, "SHA512", 0 },
};

/* The curve OIDs, as CKA_EC_PARAMS carries them. */
static const uint8_t OID_P256[]    = { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
static const uint8_t OID_P384[]    = { 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22 };
static const uint8_t OID_ED25519[] = { 0x06, 0x03, 0x2B, 0x65, 0x70 };

const char *pkiops_alg_name(enum pkiops_alg a) {
    return (unsigned)a < PKIOPS_ALG_COUNT ? ALG[a].name : NULL;
}

const char *pkiops_alg_digest(enum pkiops_alg a) {
    return (unsigned)a < PKIOPS_ALG_COUNT ? ALG[a].digest : NULL;
}

/* --- keys that do not sign (docs/fhsm-crypt-plan.md stage 1) ---------------
 *
 * Secret keys, made on the token and kept there: sensitive, not extractable,
 * private to the logged-in user. What each is for is set at generation and
 * nothing else: an AES key encrypts and wraps, an HMAC key signs and verifies
 * a MAC. HMAC keys are 32 bytes, the strength of HMAC-SHA-256 and enough for
 * the longer hashes too -- SP 800-107 bounds an HMAC's strength by its key
 * and by the hash, and 256 bits is not the smaller of the two for any SHA-2.
 * ------------------------------------------------------------------------- */
#define CKA_PRIVATE_      0x00000002UL
#define CKA_ENCRYPT_      0x00000104UL
#define CKA_DECRYPT_      0x00000105UL
#define CKA_WRAP_         0x00000106UL
#define CKA_UNWRAP_       0x00000107UL
#define CKA_VALUE_LEN_    0x00000161UL
#define CKA_EXTRACTABLE_  0x00000162UL
#define CKK_GENERIC_SECRET_ 0x00000010UL
#define CKM_RSA_PKCS_OAEP_ 0x00000009UL
#define CKK_AES_          0x0000001FUL

static const struct skeyinfo {
    const char *name;
    CK_ULONG    keytype, keygen, len;
    int         cipher;             /* 1: encrypt and wrap; 0: MAC */
} SKEY[PKIOPS_SKEY_COUNT] = {
    [PKIOPS_SKEY_AES128] = { "aes128", CKK_AES_,            0x1080UL, 16, 1 },
    [PKIOPS_SKEY_AES256] = { "aes256", CKK_AES_,            0x1080UL, 32, 1 },
    [PKIOPS_SKEY_HMAC]   = { "hmac",   CKK_GENERIC_SECRET_, 0x0350UL, 32, 0 },
    /* A key pair, not a secret key: generated by keygen_oaep below. */
    [PKIOPS_SKEY_RSA_OAEP] = { "rsa-oaep", CKK_RSA_,        0x0000UL,  0, 2 },
};

static int skey_index(const char *name, enum pkiops_skey *out) {
    for (unsigned i = 0; name && i < PKIOPS_SKEY_COUNT; i++)
        if (!strcmp(name, SKEY[i].name)) { *out = (enum pkiops_skey)i; return 1; }
    return 0;
}

const char *pkiops_skey_name(enum pkiops_skey k) {
    return (unsigned)k < PKIOPS_SKEY_COUNT ? SKEY[k].name : NULL;
}

const char *pkiops_skey_list(void) { return "aes128, aes256, hmac, rsa-oaep"; }

int pkiops_skey_parse(const char *name, enum pkiops_skey *out, struct p11_err *e) {
    if (skey_index(name, out)) return 0;
    for (unsigned i = 0; name && i < PKIOPS_ALG_COUNT; i++)
        if (!strcmp(name, ALG[i].name))
            return p11_fail(e, 1, "\"%s\" is a signature algorithm: "
                                  "fhsm-csr keygen --alg %s makes it.\n", name, name);
    return p11_fail(e, 1, "\"%s\" is not a key fhsm-crypt makes.\n"
                          "  One of: %s\n", name ? name : "", pkiops_skey_list());
}

/* RSA 3072 for RSA-OAEP and nothing else: CKA_ALLOWED_MECHANISMS names OAEP
 * alone on both halves, so the pair cannot sign, and every usage is stated.
 * The private half is sensitive and stays on the token. */
static int keygen_oaep(CK_SESSION_HANDLE s, const char *label, pkiops_handle *key,
                       struct p11_err *e) {
    CK_BYTE yes = 1, no = 0;
    CK_ULONG bits = 3072, allowed = CKM_RSA_PKCS_OAEP_, lab = (CK_ULONG)strlen(label);
    static const CK_BYTE f4[] = { 0x01, 0x00, 0x01 };
    CK_ATTRIBUTE pub[] = {
        { CKA_LABEL, (void *)(uintptr_t)label, lab }, { CKA_TOKEN, &yes, 1 },
        { CKA_MODULUS_BITS_, &bits, sizeof bits },
        { CKA_PUBLIC_EXPONENT_, (void *)(uintptr_t)f4, sizeof f4 },
        { CKA_ENCRYPT_, &yes, 1 }, { CKA_WRAP_, &yes, 1 }, { CKA_VERIFY_, &no, 1 },
        { CKA_ALLOWED_MECHANISMS_, &allowed, sizeof allowed },
    };
    CK_ATTRIBUTE priv[] = {
        { CKA_LABEL, (void *)(uintptr_t)label, lab }, { CKA_TOKEN, &yes, 1 },
        { CKA_PRIVATE_, &yes, 1 }, { CKA_SENSITIVE_, &yes, 1 }, { CKA_EXTRACTABLE_, &no, 1 },
        { CKA_DECRYPT_, &yes, 1 }, { CKA_UNWRAP_, &yes, 1 }, { CKA_SIGN_, &no, 1 },
        { CKA_ALLOWED_MECHANISMS_, &allowed, sizeof allowed },
    };
    CK_MECHANISM m = { 0x0000UL /* CKM_RSA_PKCS_KEY_PAIR_GEN */, NULL, 0 };
    CK_OBJECT_HANDLE hp = 0, hk = 0;
    CK_RV rv = p11.GenerateKeyPair(s, &m, pub, sizeof pub / sizeof pub[0],
                                   priv, sizeof priv / sizeof priv[0], &hp, &hk);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_GenerateKeyPair failed (0x%lx)\n", (unsigned long)rv);
    *key = (pkiops_handle)hk;
    return 0;
}

int pkiops_keygen_secret(pkiops_handle session, const char *label, enum pkiops_skey k,
                         pkiops_handle *key, struct p11_err *e) {
    if ((unsigned)k >= PKIOPS_SKEY_COUNT) return p11_fail(e, 1, "no such key type\n");
    if (k == PKIOPS_SKEY_RSA_OAEP) return keygen_oaep((CK_SESSION_HANDLE)session, label, key, e);
    if (!p11.GenerateKey)
        return p11_fail(e, 2, "the module does not implement C_GenerateKey\n");
    const struct skeyinfo *ki = &SKEY[k];
    CK_ULONG cls = CKO_SECRET_KEY, kt = ki->keytype, len = ki->len;
    CK_BYTE yes = 1, no = 0;
    CK_MECHANISM m = { ki->keygen, NULL, 0 };
    CK_ATTRIBUTE t[16] = {
        { CKA_CLASS,        &cls, sizeof cls },
        { CKA_KEY_TYPE_,    &kt,  sizeof kt },
        { CKA_VALUE_LEN_,   &len, sizeof len },
        { CKA_LABEL,        (void *)(uintptr_t)label, (CK_ULONG)strlen(label) },
        { CKA_TOKEN,        &yes, 1 },
        { CKA_PRIVATE_,     &yes, 1 },
        { CKA_SENSITIVE_,   &yes, 1 },
        { CKA_EXTRACTABLE_, &no,  1 },
    };
    CK_ULONG n = 8;
    /* Every usage is stated, the ones the key does not have as false: what a
     * template leaves out takes the module's default, and the promise above
     * should not depend on which module this is. */
    CK_BYTE *c = ki->cipher ? &yes : &no, *mac = ki->cipher ? &no : &yes;
    t[n++] = (CK_ATTRIBUTE){ CKA_ENCRYPT_, c, 1 };
    t[n++] = (CK_ATTRIBUTE){ CKA_DECRYPT_, c, 1 };
    t[n++] = (CK_ATTRIBUTE){ CKA_WRAP_,    c, 1 };
    t[n++] = (CK_ATTRIBUTE){ CKA_UNWRAP_,  c, 1 };
    t[n++] = (CK_ATTRIBUTE){ CKA_SIGN_,    mac, 1 };
    t[n++] = (CK_ATTRIBUTE){ CKA_VERIFY_,  mac, 1 };
    t[n++] = (CK_ATTRIBUTE){ 0x10CUL /* CKA_DERIVE */, &no, 1 };
    CK_OBJECT_HANDLE h = 0;
    CK_RV rv = p11.GenerateKey((CK_SESSION_HANDLE)session, &m, t, n, &h);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_GenerateKey failed (0x%lx)\n", (unsigned long)rv);
    *key = (pkiops_handle)h;
    return 0;
}

const char *pkiops_alg_list(void) {
    return "composite, ecdsa-p256, ecdsa-p384, rsa-pss, rsa-pkcs1, ed25519, "
           "ml-dsa-44, ml-dsa-65, ml-dsa-87";
}

int pkiops_alg_parse(const char *name, enum pkiops_alg *out, struct p11_err *e) {
    for (unsigned i = 0; name && i < PKIOPS_ALG_COUNT; i++)
        if (!strcmp(name, ALG[i].name)) { *out = (enum pkiops_alg)i; return 0; }
    enum pkiops_skey k;
    if (name && skey_index(name, &k))
        return p11_fail(e, 1, "\"%s\" is a key that does not sign: "
                              "fhsm-crypt keygen --alg %s makes it.\n", name, name);
    return p11_fail(e, 1, "\"%s\" is not an algorithm these tools offer.\n"
                          "  One of: %s\n", name ? name : "", pkiops_alg_list());
}

/* The CKM_SHA256_RSA_PKCS_PSS parameters fhsm_pki's AlgorithmIdentifier
 * names: SHA-256, MGF1 with SHA-256, a 32-byte salt. */
typedef struct { CK_ULONG hashAlg, mgf, sLen; } ck_pss_params;

static void alg_mechanism(enum pkiops_alg a, CK_MECHANISM *m, ck_pss_params *pss) {
    m->mechanism = ALG[a].mech;
    m->pParameter = NULL;
    m->ulParameterLen = 0;
    if (a == PKIOPS_ALG_RSA_PSS) {
        pss->hashAlg = CKM_SHA256_; pss->mgf = CKG_MGF1_SHA256_; pss->sLen = 32;
        m->pParameter = pss;
        m->ulParameterLen = sizeof *pss;
    }
}

/* One attribute, two calls: its length, then its value, in a malloc'd buffer
 * the caller frees. */
static int get_attr(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ULONG type,
                    uint8_t **val, size_t *len, struct p11_err *e) {
    CK_ATTRIBUTE a = { type, NULL, 0 };
    CK_RV rv = p11.GetAttributeValue(s, h, &a, 1);
    if (rv != CKR_OK || a.ulValueLen == (CK_ULONG)-1)
        return p11_fail(e, 2, "C_GetAttributeValue(0x%lx) failed (0x%lx)\n",
                        (unsigned long)type, (unsigned long)rv);
    uint8_t *b = malloc(a.ulValueLen ? (size_t)a.ulValueLen : 1);
    if (!b) return p11_fail(e, 2, "out of memory\n");
    a.pValue = b;
    rv = p11.GetAttributeValue(s, h, &a, 1);
    if (rv != CKR_OK) {
        free(b);
        return p11_fail(e, 2, "C_GetAttributeValue(0x%lx) failed (0x%lx)\n",
                        (unsigned long)type, (unsigned long)rv);
    }
    *val = b;
    *len = (size_t)a.ulValueLen;
    return 0;
}

static int get_ulong(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ULONG type,
                     CK_ULONG *out, struct p11_err *e) {
    CK_ATTRIBUTE a = { type, out, sizeof *out };
    CK_RV rv = p11.GetAttributeValue(s, h, &a, 1);
    if (rv != CKR_OK || a.ulValueLen != sizeof *out)
        return p11_fail(e, 2, "C_GetAttributeValue(0x%lx) failed (0x%lx)\n",
                        (unsigned long)type, (unsigned long)rv);
    return 0;
}

/* CKA_EC_POINT as a DER OCTET STRING -- what the specification says -- or as
 * the bare point, which modules in the field also return. Told apart by the
 * length the bare form must have, not by a leading 0x04: an uncompressed
 * point begins with 0x04 too, and its second byte can read as a length. */
static int point_of(const uint8_t *p, size_t n, size_t raw_len,
                    const uint8_t **out) {
    if (n == raw_len) { *out = p; return 1; }
    if (n >= 2 && p[0] == 0x04) {
        size_t hl = 2, l = p[1];
        if (l & 0x80) {
            size_t k = l & 0x7F;
            if (k == 0 || k > 2 || n < 2 + k) return 0;
            l = 0;
            for (size_t i = 0; i < k; i++) l = (l << 8) | p[2 + i];
            hl = 2 + k;
        }
        if (hl + l == n && l == raw_len) { *out = p + hl; return 1; }
    }
    return 0;
}

/* Which algorithm the key labelled `label` signs with, from `h` -- its
 * private half when signing, its public half when verifying -- and, where the
 * key type alone does not say, from its public half: the curve, the
 * parameter set. RSA's padding is the key's CKA_ALLOWED_MECHANISMS, set at
 * generation; a key without one, made elsewhere, signs with PSS. */
static int alg_of(CK_SESSION_HANDLE s, const char *label, CK_OBJECT_HANDLE h,
                  enum pkiops_alg *out, struct p11_err *e) {
    CK_ULONG kt = 0;
    if (get_ulong(s, h, CKA_KEY_TYPE_, &kt, e)) return e->code;
    if (kt == CKK_COMPOSITE_) { *out = PKIOPS_ALG_COMPOSITE; return 0; }

    if (kt == CKK_RSA_) {
        uint8_t *v = NULL; size_t n = 0;
        struct p11_err ignored;
        int pkcs1 = 0, pss = 0, listed = 0;
        if (get_attr(s, h, CKA_ALLOWED_MECHANISMS_, &v, &n, &ignored) == 0) {
            listed = n > 0;
            for (size_t i = 0; i + sizeof(CK_ULONG) <= n; i += sizeof(CK_ULONG)) {
                CK_ULONG m; memcpy(&m, v + i, sizeof m);
                if (m == ALG[PKIOPS_ALG_RSA_PKCS1].mech) pkcs1 = 1;
                if (m == ALG[PKIOPS_ALG_RSA_PSS].mech)   pss = 1;
            }
            free(v);
        }
        /* A key whose list names neither signature mechanism -- an
         * RSA-OAEP key from fhsm-crypt -- is not one to sign with, and
         * calling it rsa-pss would send it to C_SignInit to be refused. */
        if (listed && !pkcs1 && !pss)
            return p11_fail(e, 3, "\"%s\" is an encryption key: it does not sign\n", label);
        *out = pkcs1 && !pss ? PKIOPS_ALG_RSA_PKCS1 : PKIOPS_ALG_RSA_PSS;
        return 0;
    }

    CK_OBJECT_HANDLE hpub = 0;
    if (p11_find_one_e(s, CKO_PUBLIC_KEY, label, &hpub, e)) return e->code;
    uint8_t *v = NULL; size_t n = 0;
    int rc = 3;
    if (kt == CKK_EC_ || kt == CKK_EC_EDWARDS_) {
        if (get_attr(s, hpub, CKA_EC_PARAMS_, &v, &n, e)) return e->code;
        if (kt == CKK_EC_ && n == sizeof OID_P256 && !memcmp(v, OID_P256, n))
            { *out = PKIOPS_ALG_ECDSA_P256; rc = 0; }
        else if (kt == CKK_EC_ && n == sizeof OID_P384 && !memcmp(v, OID_P384, n))
            { *out = PKIOPS_ALG_ECDSA_P384; rc = 0; }
        else if (kt == CKK_EC_EDWARDS_
                 && ((n == sizeof OID_ED25519 && !memcmp(v, OID_ED25519, n))
                     || (n == 14 && !memcmp(v, "\x13\x0C" "edwards25519", 14))))
            { *out = PKIOPS_ALG_ED25519; rc = 0; }
    } else if (kt == CKK_ML_DSA_) {
        /* The parameter set, from the length of the raw public key -- what
         * every module returns as CKA_VALUE, whatever form it gives
         * CKA_PARAMETER_SET in. */
        if (get_attr(s, hpub, CKA_VALUE, &v, &n, e)) return e->code;
        if (n == 1312) { *out = PKIOPS_ALG_MLDSA44; rc = 0; }
        if (n == 1952) { *out = PKIOPS_ALG_MLDSA65; rc = 0; }
        if (n == 2592) { *out = PKIOPS_ALG_MLDSA87; rc = 0; }
    }
    free(v);
    if (rc)
        return p11_fail(e, 3, "the key \"%s\" is not one these tools sign with "
                              "(key type 0x%lx).\n  They sign with: %s\n",
                        label, (unsigned long)kt, pkiops_alg_list());
    return 0;
}

int pkiops_key_alg(pkiops_handle session, const char *label, enum pkiops_alg *out,
                   struct p11_err *e) {
    CK_SESSION_HANDLE s = (CK_SESSION_HANDLE)session;
    CK_OBJECT_HANDLE h = 0;
    /* The public half: a session that is not logged in sees only that. */
    if (p11_find_one_e(s, CKO_PUBLIC_KEY, label, &h, e)) return e->code;
    return alg_of(s, label, h, out, e);
}

/* --- keys and requests ---------------------------------------------------- */

int pkiops_keygen(pkiops_handle session, const char *label,
                  pkiops_handle *pub, pkiops_handle *priv, struct p11_err *e) {
    return pkiops_keygen_alg(session, label, PKIOPS_ALG_COMPOSITE, pub, priv, e);
}

int pkiops_keygen_alg(pkiops_handle session, const char *label, enum pkiops_alg a,
                      pkiops_handle *pub, pkiops_handle *priv, struct p11_err *e) {
    if ((unsigned)a >= PKIOPS_ALG_COUNT) return p11_fail(e, 1, "no such algorithm\n");
    CK_MECHANISM m = { ALG[a].keygen, NULL, 0 };
    CK_BYTE t = 1;
    CK_ULONG lab = (CK_ULONG)strlen(label);
    /* The composite's templates are what they always were: label and token,
     * nothing else. The others say what the key is for, and RSA what it is
     * allowed to sign with -- which is also how the tools will know, later,
     * whether it is a PSS key or a PKCS#1 v1.5 one. */
    CK_ATTRIBUTE pub_t[6]  = { {CKA_LABEL,(void*)(uintptr_t)label,lab}, {CKA_TOKEN,&t,1} };
    CK_ATTRIBUTE priv_t[6] = { {CKA_LABEL,(void*)(uintptr_t)label,lab}, {CKA_TOKEN,&t,1} };
    CK_ULONG np = 2, nk = 2;
    CK_ULONG bits = 3072, pset = 0, allowed = ALG[a].mech;
    static const CK_BYTE f4[] = { 0x01, 0x00, 0x01 };
    if (a != PKIOPS_ALG_COMPOSITE) {
        pub_t[np++]  = (CK_ATTRIBUTE){ CKA_VERIFY_,    &t, 1 };
        priv_t[nk++] = (CK_ATTRIBUTE){ CKA_SIGN_,      &t, 1 };
        priv_t[nk++] = (CK_ATTRIBUTE){ CKA_SENSITIVE_, &t, 1 };
    }
    switch (a) {
    case PKIOPS_ALG_ECDSA_P256:
        pub_t[np++] = (CK_ATTRIBUTE){ CKA_EC_PARAMS_, (void*)(uintptr_t)OID_P256, sizeof OID_P256 };
        break;
    case PKIOPS_ALG_ECDSA_P384:
        pub_t[np++] = (CK_ATTRIBUTE){ CKA_EC_PARAMS_, (void*)(uintptr_t)OID_P384, sizeof OID_P384 };
        break;
    case PKIOPS_ALG_ED25519:
        pub_t[np++] = (CK_ATTRIBUTE){ CKA_EC_PARAMS_, (void*)(uintptr_t)OID_ED25519, sizeof OID_ED25519 };
        break;
    case PKIOPS_ALG_RSA_PSS:
    case PKIOPS_ALG_RSA_PKCS1:
        /* 3072 bits: SP 800-57 part 1's floor past 2030. */
        pub_t[np++]  = (CK_ATTRIBUTE){ CKA_MODULUS_BITS_, &bits, sizeof bits };
        pub_t[np++]  = (CK_ATTRIBUTE){ CKA_PUBLIC_EXPONENT_, (void*)(uintptr_t)f4, sizeof f4 };
        pub_t[np++]  = (CK_ATTRIBUTE){ CKA_ALLOWED_MECHANISMS_, &allowed, sizeof allowed };
        priv_t[nk++] = (CK_ATTRIBUTE){ CKA_ALLOWED_MECHANISMS_, &allowed, sizeof allowed };
        break;
    case PKIOPS_ALG_MLDSA44: pset = 1; break;       /* CKP_ML_DSA_44 */
    case PKIOPS_ALG_MLDSA65: pset = 2; break;       /* CKP_ML_DSA_65 */
    case PKIOPS_ALG_MLDSA87: pset = 3; break;       /* CKP_ML_DSA_87 */
    case PKIOPS_ALG_COMPOSITE:
    case PKIOPS_ALG_COUNT:
        break;
    }
    if (pset) pub_t[np++] = (CK_ATTRIBUTE){ CKA_PARAMETER_SET_, &pset, sizeof pset };

    CK_OBJECT_HANDLE hp = 0, hk = 0;
    CK_RV rv = p11.GenerateKeyPair((CK_SESSION_HANDLE)session, &m, pub_t, np, priv_t, nk, &hp, &hk);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_GenerateKeyPair failed (0x%lx)\n", (unsigned long)rv);
    *pub = (pkiops_handle)hp;
    *priv = (pkiops_handle)hk;
    return 0;
}

/* The public key as a SubjectPublicKeyInfo, built from the standard
 * attributes rather than from whatever a module returns as a public key's
 * CKA_VALUE -- which the specification leaves undefined for EC, RSA and
 * EdDSA keys, so a hardware module need not answer it. DER, malloc'd. */
static int spki_of(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE hpub, enum pkiops_alg a,
                   uint8_t **der, size_t *der_len, struct p11_err *e) {
    EVP_PKEY *k = NULL;
    uint8_t *v1 = NULL, *v2 = NULL; size_t n1 = 0, n2 = 0;
    int rc = 0;

    if (a == PKIOPS_ALG_COMPOSITE) {
        /* The module's own composite blob, as it has always been read. */
        static uint8_t blob[FHSM_COMPOSITE_PUB_MAX];
        CK_ATTRIBUTE g = { CKA_VALUE, blob, sizeof blob };
        CK_RV rv = p11.GetAttributeValue(s, hpub, &g, 1);
        if (rv != CKR_OK)
            return p11_fail(e, 2, "C_GetAttributeValue(CKA_VALUE) failed (0x%lx)\n", (unsigned long)rv);
        uint8_t *out = malloc(8192); size_t ol = 8192;
        if (!out) return p11_fail(e, 2, "out of memory\n");
        fhsm_rv_t r = fhsm_composite_spki(FHSM_COMPOSITE_MLDSA65_ED25519_SHA512,
                                          blob, (size_t)g.ulValueLen, out, &ol);
        if (r != FHSM_RV_OK) { free(out); return p11_fail(e, 2, "the composite public key does not encode (0x%lx)\n", (unsigned long)r); }
        *der = out; *der_len = ol;
        return 0;
    }

    if (a == PKIOPS_ALG_ECDSA_P256 || a == PKIOPS_ALG_ECDSA_P384) {
        size_t raw = a == PKIOPS_ALG_ECDSA_P256 ? 65 : 97;
        const uint8_t *pt = NULL;
        if (get_attr(s, hpub, CKA_EC_POINT_, &v1, &n1, e)) return e->code;
        if (!point_of(v1, n1, raw, &pt)) { rc = p11_fail(e, 2, "CKA_EC_POINT is not an uncompressed point\n"); goto out; }
        OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
        OSSL_PARAM *pa = NULL;
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        int ok = b && c
            && OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME,
                   a == PKIOPS_ALG_ECDSA_P256 ? "P-256" : "P-384", 0)
            && OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, pt, raw)
            && (pa = OSSL_PARAM_BLD_to_param(b)) != NULL
            && EVP_PKEY_fromdata_init(c) == 1
            && EVP_PKEY_fromdata(c, &k, EVP_PKEY_PUBLIC_KEY, pa) == 1;
        OSSL_PARAM_free(pa); OSSL_PARAM_BLD_free(b); EVP_PKEY_CTX_free(c);
        if (!ok) { rc = p11_fail(e, 2, "the EC public key does not load\n"); goto out; }
    } else if (a == PKIOPS_ALG_RSA_PSS || a == PKIOPS_ALG_RSA_PKCS1) {
        if (get_attr(s, hpub, CKA_MODULUS_, &v1, &n1, e)
            || get_attr(s, hpub, CKA_PUBLIC_EXPONENT_, &v2, &n2, e)) { rc = e->code; goto out; }
        BIGNUM *bn_n = BN_bin2bn(v1, (int)n1, NULL), *bn_e = BN_bin2bn(v2, (int)n2, NULL);
        OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
        OSSL_PARAM *pa = NULL;
        EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
        int ok = bn_n && bn_e && b && c
            && OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_N, bn_n)
            && OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_E, bn_e)
            && (pa = OSSL_PARAM_BLD_to_param(b)) != NULL
            && EVP_PKEY_fromdata_init(c) == 1
            && EVP_PKEY_fromdata(c, &k, EVP_PKEY_PUBLIC_KEY, pa) == 1;
        OSSL_PARAM_free(pa); OSSL_PARAM_BLD_free(b); EVP_PKEY_CTX_free(c);
        BN_free(bn_n); BN_free(bn_e);
        if (!ok) { rc = p11_fail(e, 2, "the RSA public key does not load\n"); goto out; }
    } else if (a == PKIOPS_ALG_ED25519) {
        const uint8_t *pt = NULL;
        if (get_attr(s, hpub, CKA_EC_POINT_, &v1, &n1, e)) return e->code;
        if (!point_of(v1, n1, 32, &pt)) { rc = p11_fail(e, 2, "CKA_EC_POINT is not an Ed25519 key\n"); goto out; }
        k = EVP_PKEY_new_raw_public_key_ex(NULL, "ED25519", NULL, pt, 32);
        if (!k) { rc = p11_fail(e, 2, "the Ed25519 public key does not load\n"); goto out; }
    } else {
        const char *nm = a == PKIOPS_ALG_MLDSA44 ? "ML-DSA-44"
                       : a == PKIOPS_ALG_MLDSA65 ? "ML-DSA-65" : "ML-DSA-87";
        if (get_attr(s, hpub, CKA_VALUE, &v1, &n1, e)) return e->code;
        k = EVP_PKEY_new_raw_public_key_ex(NULL, nm, NULL, v1, n1);
        if (!k) { rc = p11_fail(e, 2, "the ML-DSA public key does not load\n"); goto out; }
    }
    {
        uint8_t *d = NULL;
        int dl = i2d_PUBKEY(k, &d);
        if (dl <= 0) { rc = p11_fail(e, 2, "the public key does not encode\n"); goto out; }
        *der = malloc((size_t)dl);
        if (!*der) { OPENSSL_free(d); rc = p11_fail(e, 2, "out of memory\n"); goto out; }
        memcpy(*der, d, (size_t)dl);
        *der_len = (size_t)dl;
        OPENSSL_free(d);
    }
out:
    EVP_PKEY_free(k); free(v1); free(v2);
    return rc;
}

/* A signer that reaches the module, for any of the algorithms. */
struct tsigner { CK_SESSION_HANDLE s; CK_OBJECT_HANDLE priv; enum pkiops_alg alg; };

static fhsm_rv_t tok_sign(void *vctx, const uint8_t *tbs, size_t tbs_len,
                          uint8_t *sig, size_t *sig_len) {
    struct tsigner *g = vctx;
    if (g->alg == PKIOPS_ALG_COMPOSITE) {
        /* The composite's path, unchanged. */
        struct signer sg = { g->s, g->priv };
        return p11_sign(&sg, tbs, tbs_len, sig, sig_len);
    }
    CK_MECHANISM m; ck_pss_params pss;
    alg_mechanism(g->alg, &m, &pss);
    CK_RV rv = p11.SignInit(g->s, &m, g->priv);
    if (rv != CKR_OK) return (fhsm_rv_t)rv;
    static uint8_t raw[FHSM_PKI_SIG_MAX];
    CK_ULONG n = sizeof raw;
    rv = p11.Sign(g->s, (CK_BYTE*)(uintptr_t)tbs, (CK_ULONG)tbs_len, raw, &n);
    if (rv != CKR_OK) return (fhsm_rv_t)rv;
    /* PKCS#11 gives ECDSA as r || s; X.509 and CMS carry DER. */
    if (ALG[g->alg].ecdsa_half) return fhsm_pki_ecdsa_raw_to_der(raw, (size_t)n, sig, sig_len);
    if ((size_t)n > *sig_len) return FHSM_RV_BUFFER_TOO_SMALL;
    memcpy(sig, raw, (size_t)n);
    *sig_len = (size_t)n;
    return FHSM_RV_OK;
}

/* The key labelled `label`, ready to sign: its private half, its algorithm,
 * and the signer for fhsm_pki. With `want_spki`, its public key as well --
 * looked up first, as the request and root builders always did, so a missing
 * label is reported the same way. `*spki` is malloc'd. */
static int token_signer(CK_SESSION_HANDLE s, const char *label, int want_spki,
                        struct tsigner *ts, fhsm_pki_signer_t *ps,
                        uint8_t **spki, struct p11_err *e) {
    CK_OBJECT_HANDLE hpub = 0, hpriv = 0;
    if (want_spki && p11_find_one_e(s, CKO_PUBLIC_KEY, label, &hpub, e)) return e->code;
    if (p11_find_one_e(s, CKO_PRIVATE_KEY, label, &hpriv, e)) return e->code;
    enum pkiops_alg a;
    if (alg_of(s, label, hpriv, &a, e)) return e->code;
    const uint8_t *ad = NULL; size_t adl = 0;
    if (fhsm_pki_algid(ALG[a].sig, &ad, &adl) != FHSM_RV_OK)
        return p11_fail(e, 2, "no AlgorithmIdentifier for %s\n", ALG[a].name);
    ts->s = s; ts->priv = hpriv; ts->alg = a;
    *ps = (fhsm_pki_signer_t){ ad, adl, NULL, 0, tok_sign, ts };
    if (want_spki) {
        size_t sl = 0;
        if (spki_of(s, hpub, a, spki, &sl, e)) return e->code;
        ps->spki = *spki; ps->spki_len = sl;
    }
    return 0;
}

int pkiops_csr(pkiops_handle session, const char *label, const char *subject,
               uint8_t *der, size_t *der_len, struct p11_err *e) {
    struct tsigner ts; fhsm_pki_signer_t ps; uint8_t *spki = NULL;
    if (token_signer((CK_SESSION_HANDLE)session, label, 1, &ts, &ps, &spki, e)) {
        free(spki); return e->code;
    }
    fhsm_rv_t r = fhsm_pki_csr(&ps, subject, der, der_len);
    free(spki);
    if (r != FHSM_RV_OK)
        return p11_fail(e, 2, "building the request failed (0x%lx)\n", (unsigned long)r);
    return 0;
}

int pkiops_root(pkiops_handle session, const char *label, const char *subject,
                long serial, int days,
                uint8_t *der, size_t *der_len, struct p11_err *e) {
    struct tsigner ts; fhsm_pki_signer_t ps; uint8_t *spki = NULL;
    if (token_signer((CK_SESSION_HANDLE)session, label, 1, &ts, &ps, &spki, e)) {
        free(spki); return e->code;
    }
    fhsm_rv_t r = fhsm_pki_selfsigned(&ps, subject, serial, days, der, der_len);
    free(spki);
    if (r != FHSM_RV_OK)
        return p11_fail(e, 2, "building the certificate failed (0x%lx)\n", (unsigned long)r);
    return 0;
}

/* --- signing ---------------------------------------------------------------
 *
 * One operation at a time per process, as the module allows one per session:
 * the algorithm the current one began with is kept here, for the ECDSA
 * signature's conversion at the end. */
static enum pkiops_alg g_stream_alg;

int pkiops_sign_begin(pkiops_handle session, const char *label, struct p11_err *e) {
    CK_SESSION_HANDLE s = (CK_SESSION_HANDLE)session;
    CK_OBJECT_HANDLE hpriv = 0;
    if (p11_find_one_e(s, CKO_PRIVATE_KEY, label, &hpriv, e)) return e->code;
    enum pkiops_alg a;
    if (alg_of(s, label, hpriv, &a, e)) return e->code;
    CK_MECHANISM m; ck_pss_params pss;
    alg_mechanism(a, &m, &pss);
    CK_RV rv = p11.SignInit(s, &m, hpriv);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_SignInit failed (0x%lx)\n", (unsigned long)rv);
    g_stream_alg = a;
    return 0;
}

int pkiops_sign_update(pkiops_handle session, const uint8_t *data, size_t len,
                       struct p11_err *e) {
    CK_RV rv = p11.SignUpdate((CK_SESSION_HANDLE)session, (CK_BYTE*)(uintptr_t)data, (CK_ULONG)len);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_SignUpdate failed (0x%lx)\n", (unsigned long)rv);
    return 0;
}

int pkiops_sign_end(pkiops_handle session, uint8_t **sig, size_t *sig_len,
                    struct p11_err *e) {
    CK_SESSION_HANDLE s = (CK_SESSION_HANDLE)session;
    /* Ask the module for the length rather than assuming it: the size is a
     * property of the mechanism, and hard-coding one here is how the RSA
     * query ended up wrong once already. */
    CK_ULONG need = 0;
    CK_RV rv = p11.SignFinal(s, NULL, &need);
    if (rv != CKR_OK)
        return p11_fail(e, 2, "C_SignFinal (size query) failed (0x%lx)\n", (unsigned long)rv);
    CK_BYTE *buf = malloc(need);
    if (!buf) return p11_fail(e, 2, "out of memory\n");
    CK_ULONG n = need;
    rv = p11.SignFinal(s, buf, &n);
    if (rv != CKR_OK) {
        free(buf);
        return p11_fail(e, 2, "C_SignFinal failed (0x%lx)\n", (unsigned long)rv);
    }
    /* ECDSA is written as DER, so that `openssl dgst -verify` and anything
     * else reads it; the module gave r || s. */
    if (ALG[g_stream_alg].ecdsa_half) {
        size_t dl = 2 * (size_t)n + 16;
        uint8_t *d = malloc(dl);
        fhsm_rv_t r = d ? fhsm_pki_ecdsa_raw_to_der(buf, (size_t)n, d, &dl) : FHSM_RV_HOST_MEMORY;
        free(buf);
        if (r != FHSM_RV_OK) { free(d); return p11_fail(e, 2, "encoding the ECDSA signature failed (0x%lx)\n", (unsigned long)r); }
        *sig = d; *sig_len = dl;
        return 0;
    }
    *sig = buf;
    *sig_len = (size_t)n;
    return 0;
}

int pkiops_verify_begin(pkiops_handle session, const char *label, struct p11_err *e) {
    CK_SESSION_HANDLE s = (CK_SESSION_HANDLE)session;
    CK_OBJECT_HANDLE hpub = 0;
    if (p11_find_one_e(s, CKO_PUBLIC_KEY, label, &hpub, e)) return e->code;
    enum pkiops_alg a;
    if (alg_of(s, label, hpub, &a, e)) return e->code;
    CK_MECHANISM m; ck_pss_params pss;
    alg_mechanism(a, &m, &pss);
    CK_RV rv = p11.VerifyInit(s, &m, hpub);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_VerifyInit failed (0x%lx)\n", (unsigned long)rv);
    g_stream_alg = a;
    return 0;
}

int pkiops_verify_update(pkiops_handle session, const uint8_t *data, size_t len,
                         struct p11_err *e) {
    CK_RV rv = p11.VerifyUpdate((CK_SESSION_HANDLE)session, (CK_BYTE*)(uintptr_t)data, (CK_ULONG)len);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_VerifyUpdate failed (0x%lx)\n", (unsigned long)rv);
    return 0;
}

/* An ECDSA signature in DER back to the r || s PKCS#11 wants. 0 if it is not
 * one -- which is a signature that does not match, not a failure to run. */
static int ecdsa_der_to_raw(const uint8_t *der, size_t n, size_t half, uint8_t *raw) {
    const uint8_t *p = der;
    ECDSA_SIG *es = d2i_ECDSA_SIG(NULL, &p, (long)n);
    int ok = es && p == der + n
          && BN_bn2binpad(ECDSA_SIG_get0_r(es), raw, (int)half) == (int)half
          && BN_bn2binpad(ECDSA_SIG_get0_s(es), raw + half, (int)half) == (int)half;
    ECDSA_SIG_free(es);
    return ok;
}

int pkiops_verify_end(pkiops_handle session, const uint8_t *sig, size_t sig_len,
                      int *valid, struct p11_err *e) {
    uint8_t raw[2 * 48];
    if (ALG[g_stream_alg].ecdsa_half) {
        size_t h = ALG[g_stream_alg].ecdsa_half;
        if (!ecdsa_der_to_raw(sig, sig_len, h, raw)) {
            /* Not an ECDSA signature at all. The operation is still ended:
             * the session outlives this call. */
            uint8_t zero[2 * 48] = { 0 };
            (void)p11.VerifyFinal((CK_SESSION_HANDLE)session, zero, (CK_ULONG)(2 * h));
            *valid = 0;
            return 0;
        }
        sig = raw;
        sig_len = 2 * h;
    }
    CK_RV rv = p11.VerifyFinal((CK_SESSION_HANDLE)session, (CK_BYTE*)(uintptr_t)sig, (CK_ULONG)sig_len);
    if (rv == CKR_SIGNATURE_INVALID || rv == CKR_SIGNATURE_LEN_RANGE) { *valid = 0; return 0; }
    if (rv != CKR_OK) return p11_fail(e, 2, "C_VerifyFinal failed (0x%lx)\n", (unsigned long)rv);
    *valid = 1;
    return 0;
}

/* --- CMS ------------------------------------------------------------------ */

struct pkiops_sha512 { EVP_MD *md; EVP_MD_CTX *c; };

/* SHA-512 of a stream. The only thing that has to see the data: with signed
 * attributes the signature covers the attributes, so a file of any size costs
 * exactly one pass and nothing is held. pkiops_sha512_end frees the state
 * whatever happened, so a caller that gives up after a failed update still
 * calls it. */
struct pkiops_sha512 *pkiops_sha512_begin(struct p11_err *e) {
    struct pkiops_sha512 *h = calloc(1, sizeof *h);
    if (h) { h->md = EVP_MD_fetch(NULL, "SHA512", NULL); h->c = EVP_MD_CTX_new(); }
    if (!h || !h->md || !h->c || EVP_DigestInit_ex(h->c, h->md, NULL) != 1) {
        if (h) { EVP_MD_CTX_free(h->c); EVP_MD_free(h->md); free(h); }
        p11_fail(e, 2, "digest init failed\n");
        return NULL;
    }
    return h;
}

int pkiops_sha512_update(struct pkiops_sha512 *h, const uint8_t *data, size_t len,
                         struct p11_err *e) {
    if (EVP_DigestUpdate(h->c, data, len) != 1) return p11_fail(e, 2, "digest failed\n");
    return 0;
}

int pkiops_sha512_end(struct pkiops_sha512 *h, uint8_t out[64], struct p11_err *e) {
    unsigned int l = 0;
    int ok = EVP_DigestFinal_ex(h->c, out, &l) == 1 && l == 64;
    EVP_MD_CTX_free(h->c); EVP_MD_free(h->md); free(h);
    return ok ? 0 : p11_fail(e, 2, "digest failed\n");
}

/* The same for any of the CMS digests. */
struct pkiops_hash { EVP_MD *md; EVP_MD_CTX *c; };

struct pkiops_hash *pkiops_hash_begin(const char *name, struct p11_err *e) {
    struct pkiops_hash *h = calloc(1, sizeof *h);
    if (h) { h->md = name ? EVP_MD_fetch(NULL, name, NULL) : NULL; h->c = EVP_MD_CTX_new(); }
    if (!h || !h->md || !h->c || EVP_DigestInit_ex(h->c, h->md, NULL) != 1) {
        if (h) { EVP_MD_CTX_free(h->c); EVP_MD_free(h->md); free(h); }
        p11_fail(e, 2, "digest init failed\n");
        return NULL;
    }
    return h;
}

int pkiops_hash_update(struct pkiops_hash *h, const uint8_t *data, size_t len,
                       struct p11_err *e) {
    if (EVP_DigestUpdate(h->c, data, len) != 1) return p11_fail(e, 2, "digest failed\n");
    return 0;
}

int pkiops_hash_end(struct pkiops_hash *h, uint8_t out[64], size_t *out_len,
                    struct p11_err *e) {
    unsigned int l = 0;
    int ok = EVP_DigestFinal_ex(h->c, out, &l) == 1;
    EVP_MD_CTX_free(h->c); EVP_MD_free(h->md); free(h);
    if (!ok) return p11_fail(e, 2, "digest failed\n");
    *out_len = l;
    return 0;
}

int pkiops_cms_sign(pkiops_handle session, const char *label,
                    const uint8_t *cert, size_t cert_len,
                    const uint8_t *digest, size_t digest_len,
                    uint8_t *der, size_t *der_len, struct p11_err *e) {
    struct tsigner ts; fhsm_pki_signer_t ps;
    if (token_signer((CK_SESSION_HANDLE)session, label, 0, &ts, &ps, NULL, e)) return e->code;
    fhsm_rv_t r = fhsm_pki_cms(&ps, ALG[ts.alg].digest, cert, cert_len, digest, digest_len,
                               der, der_len);
    if (r != FHSM_RV_OK)
        return p11_fail(e, 2, "building the CMS failed (0x%lx)\n", (unsigned long)r);
    return 0;
}

int pkiops_cms_digest(const uint8_t *cms, size_t cms_len, const char **name) {
    return fhsm_pki_cms_digest(cms, cms_len, name) == FHSM_RV_OK ? 0 : -1;
}

int pkiops_cms_verify(const uint8_t *cms, size_t cms_len,
                      const uint8_t *digest, size_t digest_len,
                      int *verdict, struct p11_err *e) {
    fhsm_rv_t r = fhsm_pki_cms_verify(cms, cms_len, digest, digest_len);
    if (r == FHSM_RV_OK)                { *verdict = 1;  return 0; }
    if (r == FHSM_RV_SIGNATURE_INVALID) { *verdict = 0;  return 0; }
    if (r == FHSM_RV_ARGUMENTS_BAD)     { *verdict = -1; return 0; }
    return p11_fail(e, 2, "verifying the CMS failed (0x%lx)\n", (unsigned long)r);
}

/* --- the certification authority ----------------------------------------- */

int pkiops_issue(pkiops_handle session, const char *label,
                 const uint8_t *ca, size_t ca_len,
                 const uint8_t *csr, size_t csr_len,
                 const char *subject, const char *san,
                 const char *const *crl_urls, size_t n_crl_urls,
                 fhsm_cert_profile_t profile, int days,
                 uint8_t *der, size_t *der_len, int *pop_valid,
                 struct p11_err *e) {
    CK_SESSION_HANDLE s = (CK_SESSION_HANDLE)session;
    struct tsigner ts; fhsm_pki_signer_t ps;
    if (token_signer(s, label, 0, &ts, &ps, NULL, e)) return e->code;
    /* Serials come from the token's own DRBG through C_GenerateRandom -- see
     * p11_rng in tools/p11_util.h. */
    fhsm_rv_t r = fhsm_pki_issue(&ps, ca, ca_len, csr, csr_len,
                                 subject, san, crl_urls, n_crl_urls, profile,
                                 days, p11_rng, &s, der, der_len);
    if (r == FHSM_RV_SIGNATURE_INVALID) { *pop_valid = 0; return 0; }
    if (r != FHSM_RV_OK)
        return p11_fail(e, 2, "issuing the certificate failed (0x%lx)\n", (unsigned long)r);
    *pop_valid = 1;
    return 0;
}

int pkiops_crl(pkiops_handle session, const char *label,
               const uint8_t *ca, size_t ca_len, const fhsm_rev_db_t *db, int days,
               uint8_t **der, size_t *der_len, struct p11_err *e) {
    struct tsigner ts; fhsm_pki_signer_t ps;
    if (token_signer((CK_SESSION_HANDLE)session, label, 0, &ts, &ps, NULL, e)) return e->code;

    fhsm_composite_revoked_t *list = NULL;
    if (db->n) {
        list = calloc(db->n, sizeof *list);
        if (!list) return p11_fail(e, 2, "out of memory\n");
        for (size_t i = 0; i < db->n; i++) {
            int64_t t = 0;
            (void)fhsm_rev_date_to_time(db->e[i].date, &t);  /* validated at load */
            list[i].serial     = db->e[i].serial;
            list[i].serial_len = db->e[i].serial_len;
            list[i].date       = t;
            list[i].reason     = db->e[i].reason;
        }
    }

    size_t cap = 8192 + db->n * 80 + FHSM_PKI_SIG_MAX;
    uint8_t *buf = malloc(cap);
    if (!buf) { free(list); return p11_fail(e, 2, "out of memory\n"); }
    size_t n = cap;
    fhsm_rv_t r = fhsm_pki_crl(&ps, ca, ca_len, list, db->n,
                               db->crl_number, days, buf, &n);
    free(list);
    if (r != FHSM_RV_OK) {
        free(buf);
        return p11_fail(e, 2, "building the revocation list failed (0x%lx)\n", (unsigned long)r);
    }
    *der = buf;
    *der_len = n;
    return 0;
}

int pkiops_ocsp(pkiops_handle session, const char *label,
                const uint8_t *req, size_t req_len,
                const uint8_t *ca, size_t ca_len,
                const uint8_t *responder, size_t responder_len,
                const fhsm_rev_db_t *db, int days, const char *req_name,
                uint8_t **resp, size_t *resp_len, fhsm_ocsp_stats_t *stats,
                struct p11_err *e) {
    struct tsigner ts; fhsm_pki_signer_t ps;
    if (token_signer((CK_SESSION_HANDLE)session, label, 0, &ts, &ps, NULL, e)) return e->code;
    char err[FHSM_REV_ERR_MAX] = "";
    int rc = fhsm_ocsp_answer_ex(req, req_len, ca, ca_len, responder, responder_len,
                                 db, days, req_name, ps.algid, ps.algid_len,
                                 tok_sign, &ts, resp, resp_len, stats, err, sizeof err);
    if (rc != FHSM_REV_OK) return p11_fail(e, rc, "%s", err);
    return 0;
}

/* --- listing -------------------------------------------------------------- */

int pkiops_slots(struct pkiops_slot **out, size_t *n, struct p11_err *e) {
    CK_SLOT_ID *all = NULL, *tok = NULL;
    CK_ULONG n_all = 0, n_tok = 0;
    *out = NULL;
    *n = 0;
    if (p11_enumerate_e(0, &all, &n_all, e)) return e->code;
    if (p11_enumerate_e(1, &tok, &n_tok, e)) { free(all); return e->code; }
    struct pkiops_slot *v = n_all ? calloc(n_all, sizeof *v) : NULL;
    if (n_all && !v) { free(all); free(tok); return p11_fail(e, 2, "out of memory\n"); }
    for (CK_ULONG i = 0; i < n_all; i++) {
        v[i].id = (pkiops_handle)all[i];
        for (CK_ULONG k = 0; k < n_tok; k++) if (tok[k] == all[i]) v[i].has_token = 1;
        if (v[i].has_token) {
            struct tok_info ti;
            memset(&ti, 0, sizeof ti);
            if (p11.GetTokenInfo(all[i], &ti) == CKR_OK)
                field(v[i].label, ti.label, sizeof ti.label);
        }
    }
    free(all); free(tok);
    *out = v;
    *n = (size_t)n_all;
    return 0;
}

/* One class at a time, in batches; the module decides what a session may see
 * -- private keys only once logged in -- and this reports what it was shown. */
static int keys_of_class(CK_SESSION_HANDLE s, CK_ULONG cls,
                         struct pkiops_key **v, size_t *n, size_t *cap,
                         struct p11_err *e) {
    CK_ULONG c = cls;
    CK_ATTRIBUTE t = { CKA_CLASS, &c, sizeof c };
    CK_RV rv = p11.FindObjectsInit(s, &t, 1);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_FindObjectsInit failed (0x%lx)\n", (unsigned long)rv);
    for (;;) {
        CK_OBJECT_HANDLE h[16]; CK_ULONG got = 0;
        rv = p11.FindObjects(s, h, 16, &got);
        if (rv != CKR_OK) {
            p11.FindObjectsFinal(s);
            return p11_fail(e, 2, "C_FindObjects failed (0x%lx)\n", (unsigned long)rv);
        }
        for (CK_ULONG i = 0; i < got; i++) {
            if (*n == *cap) {
                size_t nc = *cap ? *cap * 2 : 16;
                struct pkiops_key *nv = realloc(*v, nc * sizeof *nv);
                if (!nv) { p11.FindObjectsFinal(s); return p11_fail(e, 2, "out of memory\n"); }
                *v = nv; *cap = nc;
            }
            struct pkiops_key *k = &(*v)[(*n)++];
            memset(k, 0, sizeof *k);
            k->handle = (pkiops_handle)h[i];
            k->is_private = (cls == CKO_PRIVATE_KEY);
            char lbl[256]; CK_ULONG kt = 0;
            CK_ATTRIBUTE a[2] = { { CKA_LABEL, lbl, sizeof lbl },
                                  { CKA_KEY_TYPE_, &kt, sizeof kt } };
            /* A key without a label, or one too long for the buffer, still
             * lists: the handle identifies it, the label only names it. */
            if (p11.GetAttributeValue(s, h[i], a, 2) == CKR_OK) {
                size_t ln = a[0].ulValueLen < sizeof k->label - 1 ? (size_t)a[0].ulValueLen
                                                                  : sizeof k->label - 1;
                memcpy(k->label, lbl, ln);
                k->label[ln] = '\0';
                k->key_type = (unsigned long)kt;
            }
        }
        if (got < 16) break;
    }
    p11.FindObjectsFinal(s);
    return 0;
}

int pkiops_keys(pkiops_handle session, struct pkiops_key **out, size_t *n,
                struct p11_err *e) {
    struct pkiops_key *v = NULL;
    size_t cnt = 0, cap = 0;
    CK_SESSION_HANDLE s = (CK_SESSION_HANDLE)session;
    if (keys_of_class(s, CKO_PUBLIC_KEY,  &v, &cnt, &cap, e) ||
        keys_of_class(s, CKO_PRIVATE_KEY, &v, &cnt, &cap, e)) {
        free(v);
        return e->code;
    }
    /* Each key's algorithm, once the search is over: reading it may need a
     * search of its own -- the public half, for a curve or a parameter set --
     * and a session holds one at a time. A key it cannot name is listed
     * without one. */
    for (size_t i = 0; i < cnt; i++) {
        enum pkiops_alg a;
        struct p11_err ignored;
        if (v[i].label[0]
            && alg_of(s, v[i].label, (CK_OBJECT_HANDLE)v[i].handle, &a, &ignored) == 0)
            snprintf(v[i].alg, sizeof v[i].alg, "%s", ALG[a].name);
    }
    *out = v;
    *n = cnt;
    return 0;
}

/* --- objects: listing and deletion ------------------------------------------
 *
 * docs/fhsm-crypt-plan.md stage 0. pkiops_keys lists what can sign, for the
 * tabs that sign; this lists everything an operator may want to remove --
 * certificates and the three kinds of key -- with the CKA_ID that ties a
 * certificate to its key when the labels do not.
 * ------------------------------------------------------------------------- */
#define CKA_ID_ 0x00000102UL

static const CK_ULONG OBJ_CKO[PKIOPS_OBJ_COUNT] = {
    [PKIOPS_OBJ_CERT]    = CKO_CERTIFICATE,
    [PKIOPS_OBJ_PUBLIC]  = CKO_PUBLIC_KEY,
    [PKIOPS_OBJ_PRIVATE] = CKO_PRIVATE_KEY,
    [PKIOPS_OBJ_SECRET]  = CKO_SECRET_KEY,
};

const char *pkiops_obj_class_name(enum pkiops_obj_class c) {
    switch (c) {
    case PKIOPS_OBJ_CERT:    return "certificate";
    case PKIOPS_OBJ_PUBLIC:  return "public key";
    case PKIOPS_OBJ_PRIVATE: return "private key";
    case PKIOPS_OBJ_SECRET:  return "secret key";
    default:                 return NULL;
    }
}

static int objects_of_class(CK_SESSION_HANDLE s, enum pkiops_obj_class oc,
                            struct pkiops_object **v, size_t *n, size_t *cap,
                            struct p11_err *e) {
    CK_ULONG c = OBJ_CKO[oc];
    CK_ATTRIBUTE t = { CKA_CLASS, &c, sizeof c };
    CK_RV rv = p11.FindObjectsInit(s, &t, 1);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_FindObjectsInit failed (0x%lx)\n", (unsigned long)rv);
    for (;;) {
        CK_OBJECT_HANDLE h[16]; CK_ULONG got = 0;
        rv = p11.FindObjects(s, h, 16, &got);
        if (rv != CKR_OK) {
            p11.FindObjectsFinal(s);
            return p11_fail(e, 2, "C_FindObjects failed (0x%lx)\n", (unsigned long)rv);
        }
        for (CK_ULONG i = 0; i < got; i++) {
            if (*n == *cap) {
                size_t nc = *cap ? *cap * 2 : 16;
                struct pkiops_object *nv = realloc(*v, nc * sizeof *nv);
                if (!nv) { p11.FindObjectsFinal(s); return p11_fail(e, 2, "out of memory\n"); }
                *v = nv; *cap = nc;
            }
            struct pkiops_object *o = &(*v)[(*n)++];
            memset(o, 0, sizeof *o);
            o->handle = (pkiops_handle)h[i];
            o->cls = oc;
            /* One attribute per call. A module that does not keep CKA_ID, or
             * keeps no CKA_KEY_TYPE on a certificate, fails the whole call
             * that asks for it, and the label asked beside it would be lost
             * with it. Each may be absent or too long, and the object still
             * lists: the handle identifies it, the rest only describes it. */
            char lbl[256];
            CK_ATTRIBUTE al = { CKA_LABEL, lbl, sizeof lbl };
            if (p11.GetAttributeValue(s, h[i], &al, 1) == CKR_OK) {
                size_t ln = al.ulValueLen < sizeof o->label - 1 ? (size_t)al.ulValueLen
                                                               : sizeof o->label - 1;
                memcpy(o->label, lbl, ln);
                o->label[ln] = '\0';
            }
            uint8_t id[64];
            CK_ATTRIBUTE ai = { CKA_ID_, id, sizeof id };
            if (p11.GetAttributeValue(s, h[i], &ai, 1) == CKR_OK) {
                size_t il = ai.ulValueLen < (sizeof o->id - 1) / 2 ? (size_t)ai.ulValueLen
                                                                  : (sizeof o->id - 1) / 2;
                for (size_t k = 0; k < il; k++)
                    snprintf(o->id + 2 * k, 3, "%02x", id[k]);
            }
            if (oc != PKIOPS_OBJ_CERT) {
                CK_ULONG kt = 0;
                CK_ATTRIBUTE k = { CKA_KEY_TYPE_, &kt, sizeof kt };
                if (p11.GetAttributeValue(s, h[i], &k, 1) == CKR_OK)
                    o->key_type = (unsigned long)kt;
            }
            /* An RSA key whose allowed mechanisms are OAEP alone is an
             * encryption key; pkiops_keys would otherwise have nothing to
             * call it, since it does not sign. */
            if ((oc == PKIOPS_OBJ_PUBLIC || oc == PKIOPS_OBJ_PRIVATE) && o->key_type == CKK_RSA_) {
                uint8_t *am = NULL; size_t an = 0; struct p11_err ignored;
                if (get_attr(s, h[i], CKA_ALLOWED_MECHANISMS_, &am, &an, &ignored) == 0) {
                    if (an == sizeof(CK_ULONG)) {
                        CK_ULONG m; memcpy(&m, am, sizeof m);
                        if (m == CKM_RSA_PKCS_OAEP_) snprintf(o->alg, sizeof o->alg, "rsa-oaep");
                    }
                    free(am);
                }
            }
            /* A secret key is named by its type and CKA_VALUE_LEN, which a
             * sensitive key still answers: the length is not the value. */
            if (oc == PKIOPS_OBJ_SECRET) {
                CK_ULONG vl = 0;
                CK_ATTRIBUTE k = { CKA_VALUE_LEN_, &vl, sizeof vl };
                if (p11.GetAttributeValue(s, h[i], &k, 1) == CKR_OK) {
                    const char *nm = NULL;
                    for (unsigned q = 0; q < PKIOPS_SKEY_COUNT; q++)
                        if (SKEY[q].keytype == o->key_type && SKEY[q].len == vl) nm = SKEY[q].name;
                    if (nm) snprintf(o->alg, sizeof o->alg, "%s", nm);
                    else if (o->key_type == CKK_AES_)
                        snprintf(o->alg, sizeof o->alg, "aes%lu", (unsigned long)vl * 8);
                    else
                        snprintf(o->alg, sizeof o->alg, "secret-%lu", (unsigned long)vl);
                }
            }
        }
        if (got < 16) break;
    }
    p11.FindObjectsFinal(s);
    return 0;
}

int pkiops_objects(pkiops_handle session, unsigned classes,
                   struct pkiops_object **out, size_t *n, struct p11_err *e) {
    struct pkiops_object *v = NULL;
    size_t cnt = 0, cap = 0;
    for (int c = 0; c < PKIOPS_OBJ_COUNT; c++) {
        if (!(classes & (1u << c))) continue;
        if (objects_of_class((CK_SESSION_HANDLE)session, (enum pkiops_obj_class)c,
                             &v, &cnt, &cap, e)) {
            free(v);
            return e->code;
        }
    }
    *out = v;
    *n = cnt;
    return 0;
}

int pkiops_destroy(pkiops_handle session, pkiops_handle object, struct p11_err *e) {
    if (!p11.DestroyObject)
        return p11_fail(e, 2, "the module does not implement C_DestroyObject\n");
    CK_RV rv = p11.DestroyObject((CK_SESSION_HANDLE)session, (CK_OBJECT_HANDLE)object);
    if (rv != CKR_OK)
        return p11_fail(e, 2, "C_DestroyObject failed (0x%lx)\n", (unsigned long)rv);
    return 0;
}

/* --- an object's attributes, as a person reads them -------------------------
 *
 * For the Token tab's detail pane and `fhsm-crypt show`. Each attribute is
 * asked on its own, so a module that does not keep one -- CKA_COPYABLE is
 * v2.40, CKA_ENCAPSULATE v3.2 -- loses that line and nothing else. Values are
 * never read where the specification makes them secret: a private or secret
 * key's CKA_VALUE is not asked for at all, sensitive or not.
 * ------------------------------------------------------------------------- */
#define ATTRS_MAX 40

struct attr_out { struct pkiops_attr *v; size_t n; };

P11_PRINTF(3, 4)
static void attr_add(struct attr_out *o, const char *name, const char *fmt, ...) {
    if (o->n >= ATTRS_MAX) return;
    struct pkiops_attr *a = &o->v[o->n++];
    snprintf(a->name, sizeof a->name, "%s", name);
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(a->value, sizeof a->value, fmt, ap);
    va_end(ap);
}

/* A CK_BBOOL: 1, 0, or -1 when the module does not answer it. */
static int attr_bool(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ULONG type) {
    CK_BYTE b = 0;
    CK_ATTRIBUTE a = { type, &b, 1 };
    if (p11.GetAttributeValue(s, h, &a, 1) != CKR_OK || a.ulValueLen != 1) return -1;
    return b != 0;
}

static int attr_ul(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ULONG type, CK_ULONG *v) {
    struct p11_err ignored;
    return get_ulong(s, h, type, v, &ignored) == 0;
}

static void yes_no(struct attr_out *o, CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h,
                   const char *name, CK_ULONG type) {
    int b = attr_bool(s, h, type);
    if (b >= 0) attr_add(o, name, "%s", b ? "yes" : "no");
}

static const char *key_type_name(CK_ULONG kt) {
    switch (kt) {
    case 0x00UL: return "RSA";
    case 0x03UL: return "EC";
    case 0x10UL: return "generic secret";
    case 0x1FUL: return "AES";
    case 0x40UL: return "EC Edwards";
    case 0x41UL: return "EC Montgomery";
    case 0x49UL: return "ML-KEM";
    case 0x4AUL: return "ML-DSA";
    case 0x80004202UL: return "composite ML-DSA-65 + Ed25519";
    default:     return NULL;
    }
}

/* CKA_EC_PARAMS, named when it is one of the curves this project meets. */
static const char *curve_name(const uint8_t *p, size_t n) {
    static const uint8_t P521[] = { 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23 };
    static const uint8_t ED448[] = { 0x06, 0x03, 0x2B, 0x65, 0x71 };
    static const uint8_t X25519[] = { 0x06, 0x03, 0x2B, 0x65, 0x6E };
    static const uint8_t X448[] = { 0x06, 0x03, 0x2B, 0x65, 0x6F };
    static const struct { const uint8_t *oid; size_t len; const char *name; } C[] = {
        { OID_P256, sizeof OID_P256, "P-256" }, { OID_P384, sizeof OID_P384, "P-384" },
        { P521, sizeof P521, "P-521" }, { OID_ED25519, sizeof OID_ED25519, "Ed25519" },
        { ED448, sizeof ED448, "Ed448" }, { X25519, sizeof X25519, "X25519" },
        { X448, sizeof X448, "X448" },
    };
    for (size_t i = 0; i < sizeof C / sizeof C[0]; i++)
        if (n == C[i].len && !memcmp(p, C[i].oid, n)) return C[i].name;
    /* PKCS#11 v3 also allows a PrintableString curve name for Edwards keys. */
    if (n > 2 && p[0] == 0x13 && (size_t)p[1] + 2 == n) {
        if (n - 2 == 12 && !memcmp(p + 2, "edwards25519", 12)) return "Ed25519";
        if (n - 2 == 10 && !memcmp(p + 2, "edwards448", 10)) return "Ed448";
    }
    return NULL;
}

/* A BIO's text into a fixed buffer, terminated whatever it held. */
static void bio_text(BIO *b, char *buf, size_t cap) {
    int r = BIO_read(b, buf, (int)cap - 1);
    buf[r > 0 ? (size_t)r : 0] = '\0';
}

static void x509_line(struct attr_out *o, const char *name, const X509_NAME *xn) {
    BIO *b = BIO_new(BIO_s_mem());
    if (!b) return;
    X509_NAME_print_ex(b, xn, 0, XN_FLAG_ONELINE & ~ASN1_STRFLGS_ESC_MSB);
    char buf[256];
    bio_text(b, buf, sizeof buf);
    BIO_free(b);
    attr_add(o, name, "%s", buf);
}

static void time_line(struct attr_out *o, const char *name, const ASN1_TIME *t) {
    BIO *b = BIO_new(BIO_s_mem());
    if (!b) return;
    ASN1_TIME_print(b, t);
    char buf[64];
    bio_text(b, buf, sizeof buf);
    BIO_free(b);
    attr_add(o, name, "%s", buf);
}

static void cert_attrs(struct attr_out *o, CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h) {
    CK_ULONG ct = 0;
    if (attr_ul(s, h, 0x80UL /* CKA_CERTIFICATE_TYPE */, &ct))
        attr_add(o, "certificate type", "%s", ct == 0 ? "X.509" : "other");
    yes_no(o, s, h, "trusted", 0x86UL);
    uint8_t *der = NULL; size_t n = 0; struct p11_err ignored;
    if (get_attr(s, h, CKA_VALUE, &der, &n, &ignored)) return;
    const unsigned char *p = der;
    X509 *x = d2i_X509(NULL, &p, (long)n);
    if (x) {
        x509_line(o, "subject", X509_get_subject_name(x));
        x509_line(o, "issuer", X509_get_issuer_name(x));
        BIGNUM *bn = ASN1_INTEGER_to_BN(X509_get0_serialNumber(x), NULL);
        char *hex = bn ? BN_bn2hex(bn) : NULL;
        if (hex) attr_add(o, "serial", "%s", hex);
        OPENSSL_free(hex);
        BN_free(bn);
        time_line(o, "valid from", X509_get0_notBefore(x));
        time_line(o, "valid until", X509_get0_notAfter(x));
        X509_free(x);
    } else {
        attr_add(o, "value", "%lu bytes, not a DER certificate", (unsigned long)n);
    }
    free(der);
}

static void key_attrs(struct attr_out *o, CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h,
                      enum pkiops_obj_class oc) {
    CK_ULONG kt = 0;
    int have_kt = attr_ul(s, h, CKA_KEY_TYPE_, &kt);
    if (have_kt) {
        const char *nm = key_type_name(kt);
        if (nm) attr_add(o, "key type", "%s", nm);
        else    attr_add(o, "key type", "0x%lx", (unsigned long)kt);
    }

    /* Size, the way each family states it. */
    CK_ULONG v = 0;
    uint8_t *b = NULL; size_t bl = 0; struct p11_err ignored;
    if (have_kt && kt == 0x00UL) {
        if (attr_ul(s, h, CKA_MODULUS_BITS_, &v)) {
            attr_add(o, "size", "%lu bits", (unsigned long)v);
        } else if (!get_attr(s, h, CKA_MODULUS_, &b, &bl, &ignored)) {
            size_t z = 0;
            while (z < bl && b[z] == 0) z++;
            attr_add(o, "size", "%lu bits", (unsigned long)((bl - z) * 8));
            free(b); b = NULL;
        }
    } else if (have_kt && (kt == 0x03UL || kt == 0x40UL || kt == 0x41UL)) {
        if (!get_attr(s, h, CKA_EC_PARAMS_, &b, &bl, &ignored)) {
            const char *c = curve_name(b, bl);
            if (c) attr_add(o, "curve", "%s", c);
            else   attr_add(o, "curve", "%lu-byte parameters, not one named here", (unsigned long)bl);
            free(b); b = NULL;
        }
    } else if (have_kt && (kt == 0x49UL || kt == 0x4AUL)) {
        if (attr_ul(s, h, CKA_PARAMETER_SET_, &v)) {
            static const char *const dsa[] = { "?", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };
            static const char *const kem[] = { "?", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" };
            attr_add(o, "parameter set", "%s", v <= 3 ? (kt == 0x4AUL ? dsa : kem)[v] : "?");
        }
    } else if (oc == PKIOPS_OBJ_SECRET && attr_ul(s, h, CKA_VALUE_LEN_, &v)) {
        attr_add(o, "size", "%lu bits", (unsigned long)v * 8);
    }

    /* What it may be used for: the usage attributes that are set. */
    static const struct { CK_ULONG type; const char *name; } USE[] = {
        { 0x104UL, "encrypt" }, { 0x105UL, "decrypt" }, { 0x106UL, "wrap" },
        { 0x107UL, "unwrap" }, { 0x108UL, "sign" }, { 0x109UL, "sign-recover" },
        { 0x10AUL, "verify" }, { 0x10BUL, "verify-recover" }, { 0x10CUL, "derive" },
        { 0x633UL, "encapsulate" }, { 0x634UL, "decapsulate" },
    };
    char use[200] = ""; size_t ul = 0;
    for (size_t i = 0; i < sizeof USE / sizeof USE[0]; i++)
        if (attr_bool(s, h, USE[i].type) == 1) {
            int w = snprintf(use + ul, sizeof use - ul, "%s%s", ul ? ", " : "", USE[i].name);
            if (w > 0 && (size_t)w < sizeof use - ul) ul += (size_t)w;
        }
    attr_add(o, "usage", "%s", ul ? use : "none");

    /* CKA_ALLOWED_MECHANISMS: absent or empty means any the key type allows. */
    if (!get_attr(s, h, CKA_ALLOWED_MECHANISMS_, &b, &bl, &ignored)) {
        char m[200] = ""; size_t ml = 0;
        for (size_t i = 0; i + sizeof(CK_ULONG) <= bl; i += sizeof(CK_ULONG)) {
            CK_ULONG mech;
            memcpy(&mech, b + i, sizeof mech);
            char mb[32];
            int w = snprintf(m + ml, sizeof m - ml, "%s%s", ml ? ", " : "", mech_name(mech, mb));
            if (w > 0 && (size_t)w < sizeof m - ml) ml += (size_t)w;
        }
        attr_add(o, "allowed mechanisms", "%s", ml ? m : "any");
        free(b); b = NULL;
    }

    if (oc != PKIOPS_OBJ_PUBLIC) {
        yes_no(o, s, h, "sensitive", CKA_SENSITIVE_);
        yes_no(o, s, h, "always sensitive", 0x165UL);
        yes_no(o, s, h, "extractable", CKA_EXTRACTABLE_);
        yes_no(o, s, h, "never extractable", 0x164UL);
        yes_no(o, s, h, "always authenticate", 0x202UL);
        yes_no(o, s, h, "wrap with trusted only", 0x210UL);
    }
    yes_no(o, s, h, "generated on the token", 0x163UL);
    if (attr_ul(s, h, 0x166UL /* CKA_KEY_GEN_MECHANISM */, &v) && v != (CK_ULONG)-1) {
        char mb[32];
        attr_add(o, "generated with", "%s", mech_name(v, mb));
    }
}

int pkiops_object_attrs(pkiops_handle session, pkiops_handle object,
                        struct pkiops_attr **out, size_t *n, struct p11_err *e) {
    CK_SESSION_HANDLE s = (CK_SESSION_HANDLE)session;
    CK_OBJECT_HANDLE h = (CK_OBJECT_HANDLE)object;
    struct attr_out o = { calloc(ATTRS_MAX, sizeof(struct pkiops_attr)), 0 };
    if (!o.v) return p11_fail(e, 2, "out of memory\n");

    /* The class is asked, not taken from the list: a handle that went stale
     * since the list was read answers nothing, and says so here. */
    CK_ULONG c = 0;
    if (!attr_ul(s, h, CKA_CLASS, &c)) {
        free(o.v);
        return p11_fail(e, 2, "object %lu does not answer (it may have been deleted)\n",
                        (unsigned long)object);
    }
    enum pkiops_obj_class oc = c == CKO_CERTIFICATE ? PKIOPS_OBJ_CERT
                             : c == CKO_PUBLIC_KEY  ? PKIOPS_OBJ_PUBLIC
                             : c == CKO_PRIVATE_KEY ? PKIOPS_OBJ_PRIVATE
                             :                        PKIOPS_OBJ_SECRET;
    attr_add(&o, "class", "%s", pkiops_obj_class_name(oc));

    char lbl[256];
    CK_ATTRIBUTE al = { CKA_LABEL, lbl, sizeof lbl - 1 };
    if (p11.GetAttributeValue(s, h, &al, 1) == CKR_OK) {
        lbl[al.ulValueLen < sizeof lbl ? al.ulValueLen : sizeof lbl - 1] = '\0';
        attr_add(&o, "label", "%s", lbl);
    }
    uint8_t id[64];
    CK_ATTRIBUTE ai = { CKA_ID_, id, sizeof id };
    if (p11.GetAttributeValue(s, h, &ai, 1) == CKR_OK && ai.ulValueLen > 0
        && ai.ulValueLen <= sizeof id) {
        char hex[2 * sizeof id + 1];
        for (CK_ULONG k = 0; k < ai.ulValueLen; k++)
            snprintf(hex + 2 * k, 3, "%02x", id[k]);
        attr_add(&o, "CKA_ID", "%s", hex);
    }
    yes_no(&o, s, h, "on the token", CKA_TOKEN);
    yes_no(&o, s, h, "private", CKA_PRIVATE_);
    yes_no(&o, s, h, "modifiable", 0x170UL);
    yes_no(&o, s, h, "destroyable", 0x172UL);

    if (oc == PKIOPS_OBJ_CERT) cert_attrs(&o, s, h);
    else                       key_attrs(&o, s, h, oc);

    *out = o.v;
    *n = o.n;
    return 0;
}

/* --- file encryption with a token AES key (docs/fhsm-crypt-plan.md stage 2)
 *
 * CMS AuthEnvelopedData, one KEK recipient, AES-256-GCM content; the
 * structure is written and read by tools/cms_env.c. The content key is 32
 * fresh bytes per file, wrapped and unwrapped by the token's AES key with
 * AES key wrap (RFC 3394) through C_Encrypt and C_Decrypt: the token key
 * never leaves the token, and the content key lives in this process for as
 * long as the file takes, then is cleansed.
 *
 * The KEK identifier is the key's label, so a file says which key opens it
 * and decryption finds that key itself.
 *
 * Nothing is written over an existing file, and nothing is left behind on
 * failure: output goes to a temporary file beside its destination, renamed
 * into place only once complete -- for decryption, only once the GCM tag
 * has verified, so plaintext that does not authenticate is never kept.
 * ------------------------------------------------------------------------- */
#include "cms_env.h"

#include <errno.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509v3.h>
#include <sys/stat.h>
#include <unistd.h>

#define CKM_AES_KEY_WRAP_ 0x00002109UL
#define ENV_CHUNK         65536u
#define ENV_TAG_LEN       16u
#define ENV_NONCE_LEN     12u

/* The secret AES key labelled `label`, and its size in bits. */
static int env_key(CK_SESSION_HANDLE s, const char *label, CK_OBJECT_HANDLE *h, int *bits,
                   struct p11_err *e) {
    if (p11_find_one_e(s, CKO_SECRET_KEY, label, h, e)) return e->code;
    CK_ULONG kt = 0, vl = 0;
    if (get_ulong(s, *h, CKA_KEY_TYPE_, &kt, e)) return e->code;
    if (kt != CKK_AES_)
        return p11_fail(e, 3, "the secret key \"%s\" is not an AES key\n", label);
    if (get_ulong(s, *h, CKA_VALUE_LEN_, &vl, e)) return e->code;
    if (vl != 16 && vl != 24 && vl != 32)
        return p11_fail(e, 3, "the AES key \"%s\" is %lu bytes long\n", label, (unsigned long)vl);
    *bits = (int)vl * 8;
    return 0;
}

static int token_wrap(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, const uint8_t *cek, size_t n,
                      uint8_t *out, size_t *out_len, struct p11_err *e) {
    if (!p11.EncryptInit || !p11.Encrypt)
        return p11_fail(e, 2, "the module does not implement C_Encrypt\n");
    CK_MECHANISM m = { CKM_AES_KEY_WRAP_, NULL, 0 };
    CK_RV rv = p11.EncryptInit(s, &m, h);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_EncryptInit(CKM_AES_KEY_WRAP) failed (0x%lx)\n", (unsigned long)rv);
    CK_ULONG ol = (CK_ULONG)*out_len;
    rv = p11.Encrypt(s, (CK_BYTE *)(uintptr_t)cek, (CK_ULONG)n, out, &ol);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_Encrypt(CKM_AES_KEY_WRAP) failed (0x%lx)\n", (unsigned long)rv);
    if (ol != n + 8) return p11_fail(e, 2, "AES key wrap returned %lu bytes for %lu\n",
                                     (unsigned long)ol, (unsigned long)n);
    *out_len = (size_t)ol;
    return 0;
}

static int token_unwrap(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, const uint8_t *in, size_t n,
                        uint8_t *out, size_t want, struct p11_err *e) {
    if (!p11.DecryptInit || !p11.Decrypt)
        return p11_fail(e, 2, "the module does not implement C_Decrypt\n");
    CK_MECHANISM m = { CKM_AES_KEY_WRAP_, NULL, 0 };
    CK_RV rv = p11.DecryptInit(s, &m, h);
    if (rv != CKR_OK) return p11_fail(e, 2, "C_DecryptInit(CKM_AES_KEY_WRAP) failed (0x%lx)\n", (unsigned long)rv);
    uint8_t buf[64];
    CK_ULONG ol = sizeof buf;
    rv = p11.Decrypt(s, (CK_BYTE *)(uintptr_t)in, (CK_ULONG)n, buf, &ol);
    if (rv != CKR_OK) {
        OPENSSL_cleanse(buf, sizeof buf);
        /* AES key wrap carries its own integrity check: a wrong key fails
         * here, before a byte of content is touched. */
        return p11_fail(e, 4, "the content key does not unwrap with this key (0x%lx): "
                              "the file was not made for it, or was altered\n", (unsigned long)rv);
    }
    if (ol != want) {
        OPENSSL_cleanse(buf, sizeof buf);
        return p11_fail(e, 4, "the content key is %lu bytes; AES-%lu-GCM needs %lu\n",
                        (unsigned long)ol, (unsigned long)want * 8, (unsigned long)want);
    }
    memcpy(out, buf, want);
    OPENSSL_cleanse(buf, sizeof buf);
    return 0;
}

/* A temporary file beside `path`, for writing; *tmp is malloc'd. */
static FILE *temp_beside(const char *path, char **tmp, struct p11_err *e) {
    size_t n = strlen(path) + 8;
    char *t = malloc(n);
    if (!t) { p11_fail(e, 2, "out of memory\n"); return NULL; }
    snprintf(t, n, "%s.XXXXXX", path);
    int fd = mkstemp(t);
    if (fd < 0) { p11_fail(e, 2, "cannot create a file beside %s: %s\n", path, strerror(errno)); free(t); return NULL; }
    FILE *f = fdopen(fd, "wb");
    if (!f) { p11_fail(e, 2, "cannot write %s: %s\n", t, strerror(errno)); close(fd); unlink(t); free(t); return NULL; }
    *tmp = t;
    return f;
}

/* Rename into place when `ok`, remove otherwise. Frees `tmp`. */
static int temp_finish(FILE *f, char *tmp, const char *path, int ok, struct p11_err *e) {
    int rc = 0;
    if (ok && (fflush(f) != 0 || fsync(fileno(f)) != 0)) {
        rc = p11_fail(e, 2, "cannot write %s: %s\n", path, strerror(errno));
        ok = 0;
    }
    if (fclose(f) != 0 && ok) { rc = p11_fail(e, 2, "cannot write %s: %s\n", path, strerror(errno)); ok = 0; }
    if (ok && rename(tmp, path) != 0) { rc = p11_fail(e, 2, "cannot rename onto %s: %s\n", path, strerror(errno)); ok = 0; }
    if (!ok) unlink(tmp);
    free(tmp);
    return rc;
}

static int refuse_existing(const char *path, struct p11_err *e) {
    struct stat st;
    if (stat(path, &st) == 0)
        return p11_fail(e, 1, "%s exists; nothing is written over it\n", path);
    return 0;
}

static const char *gcm_name(int bits) {
    return bits == 128 ? "AES-128-GCM" : bits == 192 ? "AES-192-GCM" : "AES-256-GCM";
}

/* --- RSA-OAEP recipients (docs/fhsm-crypt-plan.md stage 3) ----------------
 *
 * KeyTransRecipientInfo, RSAES-OAEP with SHA-256 and MGF1-SHA-256. The
 * content key is encrypted with the recipient's public key here, in
 * software: a public operation, for which neither the token nor a login is
 * needed -- anyone with the certificate can encrypt for its holder. Opening
 * the file is the token's: C_Decrypt with the private key.
 *
 * A recipient is named by subjectKeyIdentifier, computed as this project's
 * CA and OpenSSL compute it -- SHA-1 over the subjectPublicKey bits -- or,
 * for a certificate without that extension, by issuer and serial number.
 * On the way back the token's RSA keys are matched on the same SKI, and
 * when none matches each is tried: OAEP decryption with the wrong key fails
 * cleanly, so trying costs a refusal and reveals nothing.
 * ------------------------------------------------------------------------- */
#define CKG_MGF1_SHA256_   0x00000002UL
#define CKZ_DATA_SPECIFIED_ 0x00000001UL

typedef struct { CK_ULONG hashAlg, mgf, source; void *pSourceData; CK_ULONG ulSourceDataLen; } ck_oaep_params;

/* An RSA public key from CKA_MODULUS and CKA_PUBLIC_EXPONENT, which a
 * private key answers too. */
static EVP_PKEY *rsa_pkey_of(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h) {
    uint8_t *nb = NULL, *eb = NULL; size_t nl = 0, el = 0; struct p11_err ignored;
    EVP_PKEY *k = NULL;
    if (get_attr(s, h, CKA_MODULUS_, &nb, &nl, &ignored) || get_attr(s, h, CKA_PUBLIC_EXPONENT_, &eb, &el, &ignored))
        goto out;
    BIGNUM *n = BN_bin2bn(nb, (int)nl, NULL), *e = BN_bin2bn(eb, (int)el, NULL);
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *prm = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    if (n && e && bld && c
        && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n)
        && OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e)
        && (prm = OSSL_PARAM_BLD_to_param(bld)) != NULL
        && EVP_PKEY_fromdata_init(c) == 1)
        (void)EVP_PKEY_fromdata(c, &k, EVP_PKEY_PUBLIC_KEY, prm);
    OSSL_PARAM_free(prm); OSSL_PARAM_BLD_free(bld); EVP_PKEY_CTX_free(c);
    BN_free(n); BN_free(e);
out:
    free(nb); free(eb);
    return k;
}

/* subjectKeyIdentifier, RFC 5280 method 1: SHA-1 over the subjectPublicKey
 * BIT STRING's bits. */
static int ski_of(EVP_PKEY *k, uint8_t md[20]) {
    X509_PUBKEY *xp = NULL;
    const unsigned char *pk = NULL; int pkl = 0;
    unsigned int ml = 0;
    int ok = X509_PUBKEY_set(&xp, k) == 1
          && X509_PUBKEY_get0_param(NULL, &pk, &pkl, NULL, xp) == 1 && pkl > 0
          && EVP_Digest(pk, (size_t)pkl, md, &ml, EVP_sha1(), NULL) == 1 && ml == 20;
    X509_PUBKEY_free(xp);
    return ok;
}

/* CKA_ALLOWED_MECHANISMS absent, or naming CKM_RSA_PKCS_OAEP. */
static int oaep_allowed(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h) {
    uint8_t *v = NULL; size_t n = 0; struct p11_err ignored;
    if (get_attr(s, h, CKA_ALLOWED_MECHANISMS_, &v, &n, &ignored)) return 1;
    int ok = n == 0;
    for (size_t i = 0; i + sizeof(CK_ULONG) <= n; i += sizeof(CK_ULONG)) {
        CK_ULONG m; memcpy(&m, v + i, sizeof m);
        if (m == CKM_RSA_PKCS_OAEP_) ok = 1;
    }
    free(v);
    return ok;
}

static int oaep_encrypt(EVP_PKEY *k, const uint8_t *cek, size_t n, uint8_t *out, size_t *out_len,
                        struct p11_err *e) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    int ok = c && EVP_PKEY_encrypt_init(c) == 1
          && EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING) == 1
          && EVP_PKEY_CTX_set_rsa_oaep_md(c, EVP_sha256()) == 1
          && EVP_PKEY_CTX_set_rsa_mgf1_md(c, EVP_sha256()) == 1
          && EVP_PKEY_encrypt(c, out, out_len, cek, n) == 1;
    EVP_PKEY_CTX_free(c);
    return ok ? 0 : p11_fail(e, 2, "RSA-OAEP encryption of the content key failed\n");
}

/* The token's half: C_Decrypt with CKM_RSA_PKCS_OAEP, SHA-256, MGF1-SHA-256. */
static int token_oaep_decrypt(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, const uint8_t *in, size_t n,
                              uint8_t *out, size_t want) {
    if (!p11.DecryptInit || !p11.Decrypt) return -1;
    ck_oaep_params prm = { CKM_SHA256_, CKG_MGF1_SHA256_, CKZ_DATA_SPECIFIED_, NULL, 0 };
    CK_MECHANISM m = { CKM_RSA_PKCS_OAEP_, &prm, sizeof prm };
    if (p11.DecryptInit(s, &m, h) != CKR_OK) return -1;
    uint8_t buf[512];
    CK_ULONG ol = sizeof buf;
    CK_RV rv = p11.Decrypt(s, (CK_BYTE *)(uintptr_t)in, (CK_ULONG)n, buf, &ol);
    int ok = rv == CKR_OK && ol == want;
    if (ok) memcpy(out, buf, want);
    OPENSSL_cleanse(buf, sizeof buf);
    return ok ? 0 : -1;
}

/* A KeyTransRecipientInfo for `k`: by subjectKeyIdentifier when there is one
 * to give, by issuer and serial otherwise. */
static uint8_t *ktri_for(EVP_PKEY *k, X509 *cert, const uint8_t *cek, size_t *ri_len,
                         struct p11_err *e) {
    uint8_t ek[1024]; size_t el = sizeof ek;
    if (EVP_PKEY_get_size(k) > (int)sizeof ek) { p11_fail(e, 1, "the RSA key is larger than this handles\n"); return NULL; }
    if (oaep_encrypt(k, cek, 32, ek, &el, e)) return NULL;
    const ASN1_OCTET_STRING *cski = cert ? X509_get0_subject_key_id(cert) : NULL;
    uint8_t md[20];
    uint8_t *ri = NULL;
    if (cski) {
        ri = cmsenv_ktri_oaep(ASN1_STRING_get0_data(cski), (size_t)ASN1_STRING_length(cski),
                              NULL, 0, ek, el, ri_len);
    } else if (!cert) {
        if (!ski_of(k, md)) { p11_fail(e, 2, "cannot compute the key's identifier\n"); return NULL; }
        ri = cmsenv_ktri_oaep(md, sizeof md, NULL, 0, ek, el, ri_len);
    } else {
        /* IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber } */
        unsigned char *iss = NULL, *ser = NULL;
        int il = i2d_X509_NAME(X509_get_issuer_name(cert), &iss);
        int sl = i2d_ASN1_INTEGER((ASN1_INTEGER *)(uintptr_t)X509_get0_serialNumber(cert), &ser);
        size_t n = il > 0 && sl > 0 ? (size_t)il + (size_t)sl : 0;
        uint8_t *ias = n ? malloc(n + 6) : NULL;
        if (ias) {
            size_t at = 0;
            ias[at++] = 0x30;
            if (n < 0x80)        { ias[at++] = (uint8_t)n; }
            else if (n < 0x100)  { ias[at++] = 0x81; ias[at++] = (uint8_t)n; }
            else                 { ias[at++] = 0x82; ias[at++] = (uint8_t)(n >> 8); ias[at++] = (uint8_t)n; }
            memcpy(ias + at, iss, (size_t)il);
            memcpy(ias + at + (size_t)il, ser, (size_t)sl);
            if (n < 0x10000) ri = cmsenv_ktri_oaep(NULL, 0, ias, at + n, ek, el, ri_len);
            free(ias);
        }
        OPENSSL_free(iss); OPENSSL_free(ser);
    }
    if (!ri) p11_fail(e, 2, "cannot encode the recipient\n");
    return ri;
}

/* Stream `in_path` into `out_path` under `cek`, for the recipient `ri`. */
static int env_write(const char *in_path, const char *out_path, const uint8_t *cek,
                     const uint8_t *ri, size_t ri_len, struct p11_err *e) {
    FILE *in = fopen(in_path, "rb");
    if (!in) return p11_fail(e, 2, "cannot read %s: %s\n", in_path, strerror(errno));
    struct stat st;
    if (fstat(fileno(in), &st) != 0 || !S_ISREG(st.st_mode)) {
        fclose(in);
        return p11_fail(e, 2, "%s is not a regular file\n", in_path);
    }
    uint64_t size = (uint64_t)st.st_size;
    uint8_t nonce[ENV_NONCE_LEN], tag[ENV_TAG_LEN];
    int rc = 0, ok = 0;
    FILE *out = NULL; char *tmp = NULL;
    EVP_CIPHER *ciph = NULL; EVP_CIPHER_CTX *ctx = NULL;
    uint8_t *ib = NULL, *ob = NULL;

    if (RAND_bytes(nonce, sizeof nonce) != 1) { rc = p11_fail(e, 2, "no random bytes for the nonce\n"); goto done; }
    if (!(out = temp_beside(out_path, &tmp, e))) { rc = e->code; goto done; }
    if (cmsenv_write_head(out, ri, ri_len, 256, nonce, sizeof nonce, size, ENV_TAG_LEN)) {
        rc = p11_fail(e, 2, "cannot write %s\n", out_path); goto done;
    }
    ciph = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
    ctx = EVP_CIPHER_CTX_new();
    ib = malloc(ENV_CHUNK); ob = malloc(ENV_CHUNK + 32);
    if (!ciph || !ctx || !ib || !ob || EVP_EncryptInit_ex2(ctx, ciph, cek, nonce, NULL) != 1) {
        rc = p11_fail(e, 2, "AES-256-GCM is not available\n"); goto done;
    }
    uint64_t seen = 0;
    for (;;) {
        size_t got = fread(ib, 1, ENV_CHUNK, in);
        if (got == 0) break;
        int w = 0;
        if (EVP_EncryptUpdate(ctx, ob, &w, ib, (int)got) != 1 || fwrite(ob, 1, (size_t)w, out) != (size_t)w) {
            rc = p11_fail(e, 2, "cannot encrypt into %s\n", out_path); goto done;
        }
        seen += got;
    }
    /* The head promised `size` bytes of content; a file that changed while
     * it was read would make the structure lie about its own length. */
    if (ferror(in) || seen != size) {
        rc = p11_fail(e, 2, "%s changed while it was read\n", in_path); goto done;
    }
    int w = 0;
    if (EVP_EncryptFinal_ex(ctx, ob, &w) != 1
        || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, ENV_TAG_LEN, tag) != 1
        || cmsenv_write_tail(out, tag, ENV_TAG_LEN)) {
        rc = p11_fail(e, 2, "cannot finish %s\n", out_path); goto done;
    }
    ok = 1;
done:
    if (ib) { OPENSSL_cleanse(ib, ENV_CHUNK); free(ib); }
    if (ob) { OPENSSL_cleanse(ob, ENV_CHUNK + 32); free(ob); }
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(ciph);
    fclose(in);
    if (out) {
        struct p11_err fe;
        if (temp_finish(out, tmp, out_path, ok, &fe) && !rc) { *e = fe; rc = fe.code; }
    }
    return rc;
}

int pkiops_encrypt_file(pkiops_handle session, const char *label, const char *in_path,
                        const char *out_path, struct p11_err *e) {
    CK_SESSION_HANDLE s = (CK_SESSION_HANDLE)session;
    if (refuse_existing(out_path, e)) return e->code;
    uint8_t cek[32];
    if (RAND_priv_bytes(cek, sizeof cek) != 1) return p11_fail(e, 2, "no random bytes for the content key\n");
    uint8_t *ri = NULL; size_t ri_len = 0;
    int rc = 0;
    CK_OBJECT_HANDLE h = 0;
    struct p11_err ignored;

    if (p11_find_one_e(s, CKO_SECRET_KEY, label, &h, &ignored) == 0) {
        /* A secret key under the label: it wraps the content key itself. */
        int kbits = 0;
        uint8_t ekey[48]; size_t ekey_len = sizeof ekey;
        if (env_key(s, label, &h, &kbits, e) || token_wrap(s, h, cek, sizeof cek, ekey, &ekey_len, e)) {
            rc = e->code; goto out;
        }
        ri = cmsenv_kekri((const uint8_t *)label, strlen(label), kbits, ekey, ekey_len, &ri_len);
    } else if (p11_find_one_e(s, CKO_PUBLIC_KEY, label, &h, &ignored) == 0) {
        /* An RSA key pair: the content key goes to its public half. */
        CK_ULONG kt = 0;
        if (get_ulong(s, h, CKA_KEY_TYPE_, &kt, e)) { rc = e->code; goto out; }
        if (kt != CKK_RSA_ || !oaep_allowed(s, h)) {
            rc = p11_fail(e, 3, "the key \"%s\" is neither an AES key nor an RSA key that may "
                                "encrypt with OAEP\n", label);
            goto out;
        }
        EVP_PKEY *k = rsa_pkey_of(s, h);
        if (!k) { rc = p11_fail(e, 2, "cannot read the public key \"%s\"\n", label); goto out; }
        ri = ktri_for(k, NULL, cek, &ri_len, e);
        EVP_PKEY_free(k);
        if (!ri) { rc = e->code; goto out; }
    } else {
        rc = p11_fail(e, 3, "no AES key and no RSA encryption key labelled \"%s\"\n", label);
        goto out;
    }
    if (!ri) { rc = p11_fail(e, 2, "cannot encode the recipient\n"); goto out; }
    rc = env_write(in_path, out_path, cek, ri, ri_len, e);
out:
    OPENSSL_cleanse(cek, sizeof cek);
    free(ri);
    return rc;
}

/* The certificate in `path`, PEM or DER. */
static X509 *read_cert(const char *path, struct p11_err *e) {
    BIO *b = BIO_new_file(path, "rb");
    if (!b) { p11_fail(e, 2, "cannot read %s: %s\n", path, strerror(errno)); return NULL; }
    X509 *x = PEM_read_bio_X509(b, NULL, NULL, NULL);
    if (!x) {
        (void)BIO_reset(b);
        x = d2i_X509_bio(b, NULL);
    }
    BIO_free(b);
    if (!x) p11_fail(e, 1, "%s is not a certificate, PEM or DER\n", path);
    return x;
}

int pkiops_encrypt_file_for_cert(const char *cert_path, const char *in_path,
                                 const char *out_path, struct p11_err *e) {
    if (refuse_existing(out_path, e)) return e->code;
    X509 *x = read_cert(cert_path, e);
    if (!x) return e->code;
    EVP_PKEY *k = X509_get0_pubkey(x);
    int rc = 0;
    if (!k || !EVP_PKEY_is_a(k, "RSA")) {
        rc = p11_fail(e, 1, "%s does not certify an RSA key: only RSA-OAEP recipients are "
                            "encrypted for, for now\n", cert_path);
        X509_free(x);
        return rc;
    }
    uint8_t cek[32];
    if (RAND_priv_bytes(cek, sizeof cek) != 1) { X509_free(x); return p11_fail(e, 2, "no random bytes\n"); }
    size_t ri_len = 0;
    uint8_t *ri = ktri_for(k, x, cek, &ri_len, e);
    rc = ri ? env_write(in_path, out_path, cek, ri, ri_len, e) : e->code;
    OPENSSL_cleanse(cek, sizeof cek);
    free(ri);
    X509_free(x);
    return rc;
}

int pkiops_decrypt_file(pkiops_handle session, const char *in_path, const char *out_path,
                        char *used, size_t used_cap, struct p11_err *e) {
    CK_SESSION_HANDLE s = (CK_SESSION_HANDLE)session;
    if (refuse_existing(out_path, e)) return e->code;
    FILE *in = fopen(in_path, "rb");
    if (!in) return p11_fail(e, 2, "cannot read %s: %s\n", in_path, strerror(errno));
    struct stat st;
    if (fstat(fileno(in), &st) != 0 || !S_ISREG(st.st_mode)) {
        fclose(in);
        return p11_fail(e, 2, "%s is not a regular file\n", in_path);
    }
    uint64_t size = (uint64_t)st.st_size;

    int rc = 0, ok = 0;
    uint8_t *head = malloc(CMSENV_HEAD_MAX), *ib = NULL, *ob = NULL, tail[256];
    uint8_t cek[32];
    FILE *out = NULL; char *tmp = NULL;
    EVP_CIPHER *ciph = NULL; EVP_CIPHER_CTX *ctx = NULL;
    struct cmsenv_head hd;
    const char *why = NULL;
    const uint8_t *tag = NULL;

    if (!head) { rc = p11_fail(e, 2, "out of memory\n"); goto done; }
    size_t hn = fread(head, 1, CMSENV_HEAD_MAX, in);
    if (cmsenv_parse_head(head, hn, &hd, &why)) {
        rc = p11_fail(e, 1, "%s: %s\n", in_path, why); goto done;
    }
    if (hd.content_off > size || hd.content_len > size - hd.content_off
        || size - hd.content_off - hd.content_len > sizeof tail) {
        rc = p11_fail(e, 1, "%s: its length does not match the structure it declares\n", in_path); goto done;
    }
    size_t tn = (size_t)(size - hd.content_off - hd.content_len);
    if (fseeko(in, (off_t)(hd.content_off + hd.content_len), SEEK_SET) != 0
        || fread(tail, 1, tn, in) != tn
        || cmsenv_parse_tail(tail, tn, &hd, &tag, &why)) {
        rc = p11_fail(e, 1, "%s: %s\n", in_path, why ? why : "cannot read its end"); goto done;
    }

    /* The first recipient this token can open: a KEK recipient naming one of
     * its AES keys, then an RSA-OAEP recipient one of its RSA keys opens. */
    size_t want = (size_t)hd.gcm_bits / 8;
    int found = 0;
    char names[200] = ""; size_t nl = 0;
    for (size_t i = 0; i < hd.n_kek && !found; i++) {
        const struct cmsenv_kek *k = &hd.kek[i];
        char label[65];
        if (k->id_len == 0 || k->id_len >= sizeof label || memchr(k->id, 0, k->id_len)) continue;
        memcpy(label, k->id, k->id_len); label[k->id_len] = '\0';
        int w = snprintf(names + nl, sizeof names - nl, "%s\"%s\"", nl ? ", " : "", label);
        if (w > 0 && (size_t)w < sizeof names - nl) nl += (size_t)w;
        CK_OBJECT_HANDLE h = 0; int kbits = 0; struct p11_err ignored;
        if (env_key(s, label, &h, &kbits, &ignored)) continue;
        if (kbits != k->wrap_bits) {
            rc = p11_fail(e, 4, "the key \"%s\" is AES-%d; the file wraps its content key with AES-%d\n",
                          label, kbits, k->wrap_bits);
            goto done;
        }
        if (token_unwrap(s, h, k->ekey, k->ekey_len, cek, want, e)) { rc = e->code; goto done; }
        if (used && used_cap) snprintf(used, used_cap, "%s", label);
        found = 1;
    }
    const char *refused = NULL;
    size_t openable = 0;
    for (size_t i = 0; i < hd.n_ktri; i++) {
        if (hd.ktri[i].refused) refused = hd.ktri[i].refused; else openable++;
    }
    if (!found && openable) {
        /* The token's RSA private keys, each with the identifier its public
         * key would have. */
        struct pkiops_object *v = NULL; size_t nv = 0; struct p11_err ignored;
        if (pkiops_objects(session, 1u << PKIOPS_OBJ_PRIVATE, &v, &nv, &ignored) == 0) {
            uint8_t (*ski)[20] = calloc(nv ? nv : 1, 20);
            int *have = calloc(nv ? nv : 1, sizeof *have);
            for (size_t j = 0; ski && have && j < nv; j++) {
                if (v[j].key_type != CKK_RSA_) continue;
                EVP_PKEY *k = rsa_pkey_of(s, (CK_OBJECT_HANDLE)v[j].handle);
                have[j] = k && ski_of(k, ski[j]) ? 1 : 0;
                if (!k) have[j] = -1;
                EVP_PKEY_free(k);
            }
            /* Pass 0: keys whose identifier the recipient names. Pass 1: the
             * rest, for a recipient named by issuer and serial, or by an
             * identifier computed some other way. */
            for (int pass = 0; pass < 2 && !found && ski && have; pass++)
                for (size_t i = 0; i < hd.n_ktri && !found; i++) {
                    const struct cmsenv_ktri *t = &hd.ktri[i];
                    if (t->refused) continue;
                    for (size_t j = 0; j < nv && !found; j++) {
                        if (v[j].key_type != CKK_RSA_ || have[j] < 0) continue;
                        int match = t->ski && t->ski_len == 20 && have[j] == 1
                                    && !memcmp(t->ski, ski[j], 20);
                        if (pass == 0 ? !match : match) continue;
                        if (token_oaep_decrypt(s, (CK_OBJECT_HANDLE)v[j].handle, t->ekey, t->ekey_len,
                                               cek, want) == 0) {
                            if (used && used_cap) snprintf(used, used_cap, "%s", v[j].label);
                            found = 1;
                        }
                    }
                }
            free(ski); free(have);
        }
        free(v);
    }
    if (!found) {
        if (refused && !openable && hd.n_kek == 0)
            rc = p11_fail(e, 1, "%s: %s\n", in_path, refused);
        else if (hd.n_kek && !hd.n_ktri)
            rc = p11_fail(e, 3, "no AES key on this token is named by the file's recipients%s%s\n",
                          nl ? ": " : "", names);
        else
            rc = p11_fail(e, 3, "no key on this token opens the file%s%s%s\n",
                          nl ? ": it names " : "", names,
                          openable ? (nl ? ", and an RSA key none of these is" : ": no RSA key here is the recipient's") : "");
        goto done;
    }

    if (fseeko(in, (off_t)hd.content_off, SEEK_SET) != 0) {
        rc = p11_fail(e, 2, "cannot read %s\n", in_path); goto done;
    }
    if (!(out = temp_beside(out_path, &tmp, e))) { rc = e->code; goto done; }
    ciph = EVP_CIPHER_fetch(NULL, gcm_name(hd.gcm_bits), NULL);
    ctx = EVP_CIPHER_CTX_new();
    ib = malloc(ENV_CHUNK); ob = malloc(ENV_CHUNK + 32);
    if (!ciph || !ctx || !ib || !ob
        || EVP_DecryptInit_ex2(ctx, ciph, NULL, NULL, NULL) != 1
        || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)hd.nonce_len, NULL) != 1
        || EVP_DecryptInit_ex2(ctx, NULL, cek, hd.nonce, NULL) != 1) {
        rc = p11_fail(e, 2, "%s is not available\n", gcm_name(hd.gcm_bits)); goto done;
    }
    for (uint64_t left = hd.content_len; left; ) {
        size_t chunk = left < ENV_CHUNK ? (size_t)left : ENV_CHUNK;
        int w = 0;
        if (fread(ib, 1, chunk, in) != chunk
            || EVP_DecryptUpdate(ctx, ob, &w, ib, (int)chunk) != 1
            || fwrite(ob, 1, (size_t)w, out) != (size_t)w) {
            rc = p11_fail(e, 2, "cannot decrypt %s\n", in_path); goto done;
        }
        left -= chunk;
    }
    int w = 0;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, (int)hd.tag_len, (void *)(uintptr_t)tag) != 1
        || EVP_DecryptFinal_ex(ctx, ob, &w) != 1) {
        rc = p11_fail(e, 4, "%s does not authenticate: it was altered after it was made. "
                            "Nothing was written.\n", in_path);
        goto done;
    }
    ok = 1;
done:
    OPENSSL_cleanse(cek, sizeof cek);
    if (ib) { OPENSSL_cleanse(ib, ENV_CHUNK); free(ib); }
    if (ob) { OPENSSL_cleanse(ob, ENV_CHUNK + 32); free(ob); }
    free(head);
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(ciph);
    fclose(in);
    if (out) {
        struct p11_err fe;
        if (temp_finish(out, tmp, out_path, ok, &fe) && !rc) { *e = fe; rc = fe.code; }
    }
    return rc;
}

/* --- expert mode (docs/fhsm-gui-expert-plan.md, stage 1) -------------------
 *
 * The module, its slots, tokens and mechanisms as the module describes them,
 * and the session calls, each a thin and literal wrapper: expert mode is for
 * seeing what a module answers, so nothing here interprets, retries or
 * refuses on the module's behalf. A function the module does not implement
 * is said to be missing rather than called through NULL.
 * ------------------------------------------------------------------------- */

/* "C_GetSessionInfo failed: CKR_SESSION_HANDLE_INVALID (0xb3)". */
static int fail_rv(struct p11_err *e, const char *fn, CK_RV rv) {
    const char *nm = p11_ckr_name((unsigned long)rv);
    if (nm) return p11_fail(e, 2, "%s failed: %s (0x%lx)\n", fn, nm, (unsigned long)rv);
    return p11_fail(e, 2, "%s failed (0x%lx)\n", fn, (unsigned long)rv);
}

static int missing(struct p11_err *e, const char *fn) {
    return p11_fail(e, 2, "the module does not implement %s\n", fn);
}

/* CK_VERSION, CK_INFO, CK_SLOT_INFO, CK_SESSION_INFO, CK_MECHANISM_INFO:
 * PKCS#11 v3.2 §C.6. Declared, as CK_TOKEN_INFO above, so that the
 * operations stay usable against any module. Same ABI, same layout. */
struct ck_version { unsigned char major, minor; };
struct ck_info {
    struct ck_version cryptokiVersion;
    unsigned char     manufacturerID[32];
    CK_FLAGS          flags;
    unsigned char     libraryDescription[32];
    struct ck_version libraryVersion;
};
struct ck_slot_info {
    unsigned char     slotDescription[64];
    unsigned char     manufacturerID[32];
    CK_FLAGS          flags;
    struct ck_version hardwareVersion, firmwareVersion;
};
struct ck_session_info {
    CK_SLOT_ID slotID;
    CK_ULONG   state;
    CK_FLAGS   flags;
    CK_ULONG   ulDeviceError;
};
struct ck_mechanism_info {
    CK_ULONG ulMinKeySize, ulMaxKeySize;
    CK_FLAGS flags;
};

int pkiops_module_info(struct pkiops_module_info *out, struct p11_err *e) {
    if (!p11.GetInfo) return missing(e, "C_GetInfo");
    struct ck_info ci;
    memset(&ci, 0, sizeof ci);
    CK_RV rv = p11.GetInfo(&ci);
    if (rv != CKR_OK) return fail_rv(e, "C_GetInfo", rv);
    memset(out, 0, sizeof *out);
    out->cryptoki_major = ci.cryptokiVersion.major;
    out->cryptoki_minor = ci.cryptokiVersion.minor;
    field(out->manufacturer, ci.manufacturerID, sizeof ci.manufacturerID);
    out->flags = (unsigned long)ci.flags;
    field(out->description, ci.libraryDescription, sizeof ci.libraryDescription);
    out->library_major = ci.libraryVersion.major;
    out->library_minor = ci.libraryVersion.minor;
    return 0;
}

int pkiops_slot_info(pkiops_handle slot, struct pkiops_slot_info *out, struct p11_err *e) {
    if (!p11.GetSlotInfo) return missing(e, "C_GetSlotInfo");
    struct ck_slot_info si;
    memset(&si, 0, sizeof si);
    CK_RV rv = p11.GetSlotInfo((CK_SLOT_ID)slot, &si);
    if (rv != CKR_OK) return fail_rv(e, "C_GetSlotInfo", rv);
    memset(out, 0, sizeof *out);
    field(out->description, si.slotDescription, sizeof si.slotDescription);
    field(out->manufacturer, si.manufacturerID, sizeof si.manufacturerID);
    out->flags = (unsigned long)si.flags;
    out->hw_major = si.hardwareVersion.major; out->hw_minor = si.hardwareVersion.minor;
    out->fw_major = si.firmwareVersion.major; out->fw_minor = si.firmwareVersion.minor;
    return 0;
}

int pkiops_token_details(pkiops_handle slot, struct pkiops_token_details *out,
                         struct p11_err *e) {
    struct tok_info ti;
    memset(&ti, 0, sizeof ti);
    CK_RV rv = p11.GetTokenInfo((CK_SLOT_ID)slot, &ti);
    if (rv != CKR_OK) return fail_rv(e, "C_GetTokenInfo", rv);
    memset(out, 0, sizeof *out);
    field(out->label,        ti.label,          sizeof ti.label);
    field(out->manufacturer, ti.manufacturerID, sizeof ti.manufacturerID);
    field(out->model,        ti.model,          sizeof ti.model);
    field(out->serial,       ti.serialNumber,   sizeof ti.serialNumber);
    field(out->utc_time,     ti.utcTime,        sizeof ti.utcTime);
    out->flags           = (unsigned long)ti.flags;
    out->max_sessions    = (unsigned long)ti.ulMaxSessionCount;
    out->sessions        = (unsigned long)ti.ulSessionCount;
    out->max_rw_sessions = (unsigned long)ti.ulMaxRwSessionCount;
    out->rw_sessions     = (unsigned long)ti.ulRwSessionCount;
    out->max_pin         = (unsigned long)ti.ulMaxPinLen;
    out->min_pin         = (unsigned long)ti.ulMinPinLen;
    out->total_public    = (unsigned long)ti.ulTotalPublicMemory;
    out->free_public     = (unsigned long)ti.ulFreePublicMemory;
    out->total_private   = (unsigned long)ti.ulTotalPrivateMemory;
    out->free_private    = (unsigned long)ti.ulFreePrivateMemory;
    out->hw_major = ti.hardwareVersion[0]; out->hw_minor = ti.hardwareVersion[1];
    out->fw_major = ti.firmwareVersion[0]; out->fw_minor = ti.firmwareVersion[1];
    return 0;
}

int pkiops_mechanisms(pkiops_handle slot, struct pkiops_mechanism **out, size_t *n,
                      struct p11_err *e) {
    *out = NULL; *n = 0;
    CK_ULONG count = 0;
    CK_RV rv = p11.GetMechanismList((CK_SLOT_ID)slot, NULL, &count);
    if (rv != CKR_OK) return fail_rv(e, "C_GetMechanismList", rv);
    if (!count) return 0;
    CK_ULONG *types = calloc(count, sizeof *types);
    if (!types) return p11_fail(e, 2, "out of memory\n");
    rv = p11.GetMechanismList((CK_SLOT_ID)slot, types, &count);
    if (rv != CKR_OK) { free(types); return fail_rv(e, "C_GetMechanismList", rv); }
    struct pkiops_mechanism *m = calloc(count ? count : 1, sizeof *m);
    if (!m) { free(types); return p11_fail(e, 2, "out of memory\n"); }
    for (CK_ULONG i = 0; i < count; i++) {
        struct ck_mechanism_info mi;
        memset(&mi, 0, sizeof mi);
        m[i].type = (unsigned long)types[i];
        /* One mechanism the module cannot describe is a fact about that
         * mechanism, not a reason to show none: its row says so. */
        CK_RV r = p11.GetMechanismInfo((CK_SLOT_ID)slot, types[i], &mi);
        m[i].info_rv = (unsigned long)r;
        if (r == CKR_OK) {
            m[i].min_key = (unsigned long)mi.ulMinKeySize;
            m[i].max_key = (unsigned long)mi.ulMaxKeySize;
            m[i].flags   = (unsigned long)mi.flags;
        }
    }
    free(types);
    *out = m; *n = (size_t)count;
    return 0;
}

int pkiops_session_open(pkiops_handle slot, int read_write, pkiops_handle *session,
                        struct p11_err *e) {
    /* CKF_SERIAL_SESSION always, as v2.40 requires; CKF_RW_SESSION on request.
     * CKF_RW above is the two together. */
    CK_FLAGS f = read_write ? CKF_RW : 4UL;
    CK_SESSION_HANDLE s = 0;
    CK_RV rv = p11.OpenSession((CK_SLOT_ID)slot, f, NULL, NULL, &s);
    if (rv != CKR_OK) return fail_rv(e, "C_OpenSession", rv);
    *session = (pkiops_handle)s;
    return 0;
}

int pkiops_session_info(pkiops_handle session, struct pkiops_session_info *out,
                        struct p11_err *e) {
    if (!p11.GetSessionInfo) return missing(e, "C_GetSessionInfo");
    struct ck_session_info si;
    memset(&si, 0, sizeof si);
    CK_RV rv = p11.GetSessionInfo((CK_SESSION_HANDLE)session, &si);
    if (rv != CKR_OK) return fail_rv(e, "C_GetSessionInfo", rv);
    out->slot         = (pkiops_handle)si.slotID;
    out->state        = (unsigned long)si.state;
    out->flags        = (unsigned long)si.flags;
    out->device_error = (unsigned long)si.ulDeviceError;
    return 0;
}

int pkiops_session_close_e(pkiops_handle session, struct p11_err *e) {
    CK_RV rv = p11.CloseSession((CK_SESSION_HANDLE)session);
    return rv == CKR_OK ? 0 : fail_rv(e, "C_CloseSession", rv);
}

int pkiops_session_close_all(pkiops_handle slot, struct p11_err *e) {
    if (!p11.CloseAllSessions) return missing(e, "C_CloseAllSessions");
    CK_RV rv = p11.CloseAllSessions((CK_SLOT_ID)slot);
    return rv == CKR_OK ? 0 : fail_rv(e, "C_CloseAllSessions", rv);
}

int pkiops_login(pkiops_handle session, unsigned long user_type,
                 const uint8_t *pin, size_t pin_len, struct p11_err *e) {
    CK_RV rv = p11.Login((CK_SESSION_HANDLE)session, (CK_ULONG)user_type,
                         (CK_BYTE*)(uintptr_t)pin, (CK_ULONG)pin_len);
    return rv == CKR_OK ? 0 : fail_rv(e, "C_Login", rv);
}

int pkiops_logout(pkiops_handle session, struct p11_err *e) {
    if (!p11.Logout) return missing(e, "C_Logout");
    CK_RV rv = p11.Logout((CK_SESSION_HANDLE)session);
    return rv == CKR_OK ? 0 : fail_rv(e, "C_Logout", rv);
}

int pkiops_set_pin(pkiops_handle session,
                   const uint8_t *old_pin, size_t old_len,
                   const uint8_t *new_pin, size_t new_len, struct p11_err *e) {
    if (!p11.SetPIN) return missing(e, "C_SetPIN");
    CK_RV rv = p11.SetPIN((CK_SESSION_HANDLE)session,
                          (CK_BYTE*)(uintptr_t)old_pin, (CK_ULONG)old_len,
                          (CK_BYTE*)(uintptr_t)new_pin, (CK_ULONG)new_len);
    return rv == CKR_OK ? 0 : fail_rv(e, "C_SetPIN", rv);
}

int pkiops_init_pin(pkiops_handle session, const uint8_t *pin, size_t pin_len,
                    struct p11_err *e) {
    CK_RV rv = p11.InitPIN((CK_SESSION_HANDLE)session, (CK_BYTE*)(uintptr_t)pin,
                           (CK_ULONG)pin_len);
    return rv == CKR_OK ? 0 : fail_rv(e, "C_InitPIN", rv);
}

/* --- expert mode, stage 2: objects (docs/fhsm-gui-expert-plan.md) ---------
 *
 * Templates come from tools/p11_template, as a person typed them. Every
 * attribute is read on its own, so that one the module refuses is a fact
 * about that attribute -- CKR_ATTRIBUTE_SENSITIVE, CKR_ATTRIBUTE_TYPE_INVALID
 * -- and not a reason to show nothing.
 * ------------------------------------------------------------------------- */
#include "p11_template.h"

#define CKR_ATTRIBUTE_SENSITIVE_    0x011UL
#define CKR_ATTRIBUTE_TYPE_INVALID_ 0x012UL
#define CKR_OBJECT_HANDLE_INVALID_  0x082UL
#define CKR_SESSION_HANDLE_INVALID_ 0x0B3UL
#define CKR_SESSION_CLOSED_         0x0B0UL

/* A template as the module takes it. The values are the template's own:
 * nothing is copied, and nothing outlives the call. */
static CK_ATTRIBUTE *ck_template(const struct p11_tmpl *t, struct p11_err *e) {
    CK_ATTRIBUTE *a = calloc(t && t->n ? t->n : 1, sizeof *a);
    if (!a) { p11_fail(e, 2, "out of memory\n"); return NULL; }
    for (size_t i = 0; t && i < t->n; i++) {
        a[i].type = (CK_ULONG)t->a[i].type;
        a[i].pValue = t->a[i].value;
        a[i].ulValueLen = (CK_ULONG)t->a[i].len;
    }
    return a;
}

int pkiops_find(pkiops_handle session, const struct p11_tmpl *t, size_t max,
                pkiops_handle **out, size_t *n, struct p11_err *e) {
    *out = NULL; *n = 0;
    CK_ATTRIBUTE *a = ck_template(t, e);
    if (!a) return e->code;
    CK_RV rv = p11.FindObjectsInit((CK_SESSION_HANDLE)session, a, t ? (CK_ULONG)t->n : 0);
    free(a);
    if (rv != CKR_OK) return fail_rv(e, "C_FindObjectsInit", rv);
    pkiops_handle *h = NULL;
    size_t have = 0, room = 0;
    for (;;) {
        CK_OBJECT_HANDLE batch[64];
        CK_ULONG got = 0;
        rv = p11.FindObjects((CK_SESSION_HANDLE)session, batch, 64, &got);
        if (rv != CKR_OK) break;
        if (got == 0) break;
        if (have + got > room) {
            size_t nr = room ? room * 2 : 64;
            while (nr < have + got) nr *= 2;
            pkiops_handle *nh = realloc(h, nr * sizeof *nh);
            if (!nh) { rv = 0x002UL; break; }   /* CKR_HOST_MEMORY */
            h = nh; room = nr;
        }
        for (CK_ULONG i = 0; i < got; i++) h[have++] = (pkiops_handle)batch[i];
        if (max && have >= max) { have = max; break; }
    }
    /* Ended whatever happened: a search left open blocks the session. */
    p11.FindObjectsFinal((CK_SESSION_HANDLE)session);
    if (rv != CKR_OK) { free(h); return fail_rv(e, "C_FindObjects", rv); }
    *out = h; *n = have;
    return 0;
}

void pkiops_attrvals_free(struct pkiops_attrval *v, size_t n) {
    for (size_t i = 0; v && i < n; i++) {
        if (v[i].value) { OPENSSL_cleanse(v[i].value, v[i].len); free(v[i].value); }
        free(v[i].text);
    }
    free(v);
}

/* A nested template (CKA_WRAP_TEMPLATE and the others): its attributes'
 * types and lengths, read with the standard's second call, and never their
 * values. */
static char *nested_text(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE o, CK_ULONG type, CK_ULONG len) {
    size_t count = (size_t)len / sizeof(CK_ATTRIBUTE);
    char *txt = malloc(1024);
    if (!txt) return NULL;
    if (count == 0) { snprintf(txt, 1024, "an empty template"); return txt; }
    CK_ATTRIBUTE *in = calloc(count, sizeof *in);
    if (!in) { free(txt); return NULL; }
    CK_ATTRIBUTE outer = { type, in, (CK_ULONG)(count * sizeof *in) };
    CK_RV rv = p11.GetAttributeValue(s, o, &outer, 1);
    size_t used = 0;
    if (rv != CKR_OK) {
        const char *nm = p11_ckr_name((unsigned long)rv);
        snprintf(txt, 1024, "a template of %zu attributes; reading them: %s", count, nm ? nm : "?");
    } else {
        int w = snprintf(txt, 1024, "a template of %zu: ", count);
        used = w > 0 ? (size_t)w : 0;
        for (size_t i = 0; i < count && used < 1000; i++) {
            const char *nm = p11_cka_name((unsigned long)in[i].type);
            w = nm ? snprintf(txt + used, 1024 - used, "%s%s (%lu bytes)", i ? ", " : "", nm,
                              (unsigned long)in[i].ulValueLen)
                   : snprintf(txt + used, 1024 - used, "%s0x%lx (%lu bytes)", i ? ", " : "",
                              (unsigned long)in[i].type, (unsigned long)in[i].ulValueLen);
            if (w < 0) break;
            used += (size_t)w;
        }
    }
    free(in);
    return txt;
}

/* One attribute: its length, then its value. */
static int read_one(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE o, struct pkiops_attrval *v,
                    struct p11_err *e) {
    CK_ATTRIBUTE a = { (CK_ULONG)v->type, NULL, 0 };
    CK_RV rv = p11.GetAttributeValue(s, o, &a, 1);
    if (rv == CKR_OBJECT_HANDLE_INVALID_ || rv == CKR_SESSION_HANDLE_INVALID_
        || rv == CKR_SESSION_CLOSED_)
        return fail_rv(e, "C_GetAttributeValue", rv);
    v->rv = (unsigned long)rv;
    if (rv != CKR_OK) return 0;
    if (a.ulValueLen == ~(CK_ULONG)0) { v->rv = CKR_ATTRIBUTE_SENSITIVE_; return 0; }
    if (p11_attr_kind_of(v->type) == P11_KIND_TEMPLATE) {
        v->text = nested_text(s, o, a.type, a.ulValueLen);
        return 0;
    }
    if (a.ulValueLen == 0) return 0;
    v->value = malloc((size_t)a.ulValueLen);
    if (!v->value) return p11_fail(e, 2, "out of memory\n");
    a.pValue = v->value;
    rv = p11.GetAttributeValue(s, o, &a, 1);
    v->rv = (unsigned long)rv;
    if (rv != CKR_OK) {
        OPENSSL_cleanse(v->value, (size_t)a.ulValueLen);
        free(v->value); v->value = NULL;
        return 0;
    }
    v->len = (size_t)a.ulValueLen;
    return 0;
}

int pkiops_attr_read(pkiops_handle session, pkiops_handle object,
                     const unsigned long *types, size_t n_types,
                     struct pkiops_attrval **out, struct p11_err *e) {
    *out = NULL;
    struct pkiops_attrval *v = calloc(n_types ? n_types : 1, sizeof *v);
    if (!v) return p11_fail(e, 2, "out of memory\n");
    for (size_t i = 0; i < n_types; i++) {
        v[i].type = types[i];
        if (read_one((CK_SESSION_HANDLE)session, (CK_OBJECT_HANDLE)object, &v[i], e)) {
            pkiops_attrvals_free(v, n_types);
            return e->code;
        }
    }
    *out = v;
    return 0;
}

int pkiops_attr_read_all(pkiops_handle session, pkiops_handle object, int secrets,
                         struct pkiops_attrval **out, size_t *n, struct p11_err *e) {
    *out = NULL; *n = 0;
    /* The class first: whether a value is a key's secret depends on it. */
    struct pkiops_attrval cls = { 0 };          /* type 0: CKA_CLASS */
    if (read_one((CK_SESSION_HANDLE)session, (CK_OBJECT_HANDLE)object, &cls, e)) return e->code;
    unsigned long cls_v = ~0UL;
    if (cls.rv == CKR_OK && cls.len == sizeof cls_v && cls.value)
        memcpy(&cls_v, cls.value, sizeof cls_v);
    free(cls.value);
    free(cls.text);
    int is_key = cls_v == CKO_PRIVATE_KEY || cls_v == CKO_SECRET_KEY;

    size_t total = 0;
    while (p11_cka_at(total, NULL)) total++;
    struct pkiops_attrval *v = calloc(total ? total : 1, sizeof *v);
    if (!v) return p11_fail(e, 2, "out of memory\n");
    for (size_t i = 0; i < total; i++) {
        p11_cka_at(i, &v[i].type);
        if (is_key && !secrets && p11_attr_is_secret(v[i].type)) {
            v[i].rv = PKIOPS_ATTR_NOT_READ;
            continue;
        }
        if (read_one((CK_SESSION_HANDLE)session, (CK_OBJECT_HANDLE)object, &v[i], e)) {
            pkiops_attrvals_free(v, total);
            return e->code;
        }
    }
    *out = v; *n = total;
    return 0;
}

int pkiops_attr_set(pkiops_handle session, pkiops_handle object, const struct p11_tmpl *t,
                    struct p11_err *e) {
    if (!p11.SetAttributeValue) return missing(e, "C_SetAttributeValue");
    if (!t || !t->n) return p11_fail(e, 1, "the template is empty: nothing to set\n");
    CK_ATTRIBUTE *a = ck_template(t, e);
    if (!a) return e->code;
    CK_RV rv = p11.SetAttributeValue((CK_SESSION_HANDLE)session, (CK_OBJECT_HANDLE)object,
                                     a, (CK_ULONG)t->n);
    free(a);
    return rv == CKR_OK ? 0 : fail_rv(e, "C_SetAttributeValue", rv);
}

int pkiops_create(pkiops_handle session, const struct p11_tmpl *t, pkiops_handle *object,
                  struct p11_err *e) {
    if (!p11.CreateObject) return missing(e, "C_CreateObject");
    CK_ATTRIBUTE *a = ck_template(t, e);
    if (!a) return e->code;
    CK_OBJECT_HANDLE h = 0;
    CK_RV rv = p11.CreateObject((CK_SESSION_HANDLE)session, a, t ? (CK_ULONG)t->n : 0, &h);
    free(a);
    if (rv != CKR_OK) return fail_rv(e, "C_CreateObject", rv);
    *object = (pkiops_handle)h;
    return 0;
}

int pkiops_copy(pkiops_handle session, pkiops_handle object, const struct p11_tmpl *t,
                pkiops_handle *copy, struct p11_err *e) {
    if (!p11.CopyObject) return missing(e, "C_CopyObject");
    CK_ATTRIBUTE *a = ck_template(t, e);
    if (!a) return e->code;
    CK_OBJECT_HANDLE h = 0;
    CK_RV rv = p11.CopyObject((CK_SESSION_HANDLE)session, (CK_OBJECT_HANDLE)object,
                              a, t ? (CK_ULONG)t->n : 0, &h);
    free(a);
    if (rv != CKR_OK) return fail_rv(e, "C_CopyObject", rv);
    *copy = (pkiops_handle)h;
    return 0;
}

int pkiops_object_size(pkiops_handle session, pkiops_handle object, unsigned long *size,
                       struct p11_err *e) {
    if (!p11.GetObjectSize) return missing(e, "C_GetObjectSize");
    CK_ULONG sz = 0;
    CK_RV rv = p11.GetObjectSize((CK_SESSION_HANDLE)session, (CK_OBJECT_HANDLE)object, &sz);
    if (rv != CKR_OK) return fail_rv(e, "C_GetObjectSize", rv);
    *size = (unsigned long)sz;
    return 0;
}

/* --- expert mode, stage 3: operations (docs/fhsm-gui-expert-plan.md) ------
 *
 * The mechanism and its parameter come from tools/p11_mech, as a person typed
 * them; templates from tools/p11_template. Each call is the standard's own:
 * the size first where the standard offers it, then the call. Nothing is
 * retried or interpreted, beyond growing a buffer the module says is short.
 * ------------------------------------------------------------------------- */
#include "p11_mech.h"

#define CKR_BUFFER_TOO_SMALL_ 0x150UL

static CK_MECHANISM ck_mech(const struct p11_mech *m) {
    CK_MECHANISM c = { (CK_ULONG)m->type, m->param, (CK_ULONG)m->param_len };
    return c;
}

/* Output gathered across calls, wiped when dropped. */
struct acc { uint8_t *p; size_t n, cap; };

static int acc_room(struct acc *a, size_t more, struct p11_err *e) {
    if (a->n + more <= a->cap) return 0;
    size_t c = a->cap ? a->cap : 256;
    while (c < a->n + more) c *= 2;
    uint8_t *q = malloc(c);
    if (!q) return p11_fail(e, 2, "out of memory\n");
    if (a->p) { memcpy(q, a->p, a->n); OPENSSL_cleanse(a->p, a->cap); free(a->p); }
    a->p = q; a->cap = c;
    return 0;
}

static void acc_drop(struct acc *a) {
    if (a->p) { OPENSSL_cleanse(a->p, a->cap); free(a->p); }
    memset(a, 0, sizeof *a);
}

/* One call that writes output, CK_BYTE_PTR + CK_ULONG_PTR, with or without
 * input. `query`: ask for the size first (NULL output), as single-part calls
 * and finals do; otherwise offer room for the input and some, and grow on
 * CKR_BUFFER_TOO_SMALL. */
enum out_fn { OF_DIGEST, OF_ENCRYPT, OF_DECRYPT, OF_SIGN, OF_SIGN_RECOVER, OF_VERIFY_RECOVER,
              OF_ENCRYPT_UPDATE, OF_DECRYPT_UPDATE, OF_DIGEST_FINAL, OF_ENCRYPT_FINAL,
              OF_DECRYPT_FINAL, OF_SIGN_FINAL };

static const char *of_name(enum out_fn f) {
    static const char *const n[] = { "C_Digest", "C_Encrypt", "C_Decrypt", "C_Sign", "C_SignRecover",
        "C_VerifyRecover", "C_EncryptUpdate", "C_DecryptUpdate", "C_DigestFinal", "C_EncryptFinal",
        "C_DecryptFinal", "C_SignFinal" };
    return n[f];
}

static CK_RV of_call(enum out_fn f, CK_SESSION_HANDLE s, CK_BYTE *in, CK_ULONG n, CK_BYTE *out,
                     CK_ULONG *on) {
    switch (f) {
    case OF_DIGEST:         return p11.Digest(s, in, n, out, on);
    case OF_ENCRYPT:        return p11.Encrypt(s, in, n, out, on);
    case OF_DECRYPT:        return p11.Decrypt(s, in, n, out, on);
    case OF_SIGN:           return p11.Sign(s, in, n, out, on);
    case OF_SIGN_RECOVER:   return p11.SignRecover(s, in, n, out, on);
    case OF_VERIFY_RECOVER: return p11.VerifyRecover(s, in, n, out, on);
    case OF_ENCRYPT_UPDATE: return p11.EncryptUpdate(s, in, n, out, on);
    case OF_DECRYPT_UPDATE: return p11.DecryptUpdate(s, in, n, out, on);
    case OF_DIGEST_FINAL:   return p11.DigestFinal(s, out, on);
    case OF_ENCRYPT_FINAL:  return p11.EncryptFinal(s, out, on);
    case OF_DECRYPT_FINAL:  return p11.DecryptFinal(s, out, on);
    case OF_SIGN_FINAL:     return p11.SignFinal(s, out, on);
    }
    return 0x5UL;   /* CKR_GENERAL_ERROR */
}

static int out_call(enum out_fn f, CK_SESSION_HANDLE s, const uint8_t *in, size_t n, int query,
                    struct acc *a, struct p11_err *e) {
    CK_ULONG room = (CK_ULONG)(n + 256);
    CK_RV rv;
    if (query) {
        room = 0;
        rv = of_call(f, s, (CK_BYTE *)(uintptr_t)in, (CK_ULONG)n, NULL, &room);
        if (rv != CKR_OK) return fail_rv(e, of_name(f), rv);
    }
    for (int tries = 0; ; tries++) {
        if (acc_room(a, (size_t)room + 1, e)) return e->code;
        CK_ULONG got = room;
        rv = of_call(f, s, (CK_BYTE *)(uintptr_t)in, (CK_ULONG)n, a->p + a->n, &got);
        if (rv == CKR_BUFFER_TOO_SMALL_ && tries < 2 && got > room) { room = got; continue; }
        if (rv != CKR_OK) return fail_rv(e, of_name(f), rv);
        a->n += (size_t)got;
        return 0;
    }
}

int pkiops_x_crypt(pkiops_handle session, enum pkiops_xop op, struct p11_mech *m, pkiops_handle key,
                   const uint8_t *in, size_t in_len, const uint8_t *sig, size_t sig_len,
                   size_t chunk, uint8_t **out, size_t *out_len, struct p11_err *e) {
    *out = NULL; *out_len = 0;
    CK_SESSION_HANDLE s = (CK_SESSION_HANDLE)session;
    CK_OBJECT_HANDLE k = (CK_OBJECT_HANDLE)key;
    p11_mech_set_data_len(m, in_len);
    p11_mech_set_key(m, k);
    CK_MECHANISM cm = ck_mech(m);
    const int multi = chunk > 0;
    if (multi && (op == PKIOPS_XOP_SIGN_RECOVER || op == PKIOPS_XOP_VERIFY_RECOVER))
        return p11_fail(e, 1, "recovery has no multi-part form: leave the part size at 0\n");

    /* Init. */
    CK_RV rv;
    const char *init_name;
    switch (op) {
    case PKIOPS_XOP_DIGEST:  init_name = "C_DigestInit";  rv = p11.DigestInit(s, &cm); break;
    case PKIOPS_XOP_ENCRYPT:
        if (!p11.EncryptInit) return missing(e, "C_EncryptInit");
        init_name = "C_EncryptInit"; rv = p11.EncryptInit(s, &cm, k); break;
    case PKIOPS_XOP_DECRYPT:
        if (!p11.DecryptInit) return missing(e, "C_DecryptInit");
        init_name = "C_DecryptInit"; rv = p11.DecryptInit(s, &cm, k); break;
    case PKIOPS_XOP_SIGN:    init_name = "C_SignInit";    rv = p11.SignInit(s, &cm, k); break;
    case PKIOPS_XOP_VERIFY:  init_name = "C_VerifyInit";  rv = p11.VerifyInit(s, &cm, k); break;
    case PKIOPS_XOP_SIGN_RECOVER:
        if (!p11.SignRecoverInit || !p11.SignRecover) return missing(e, "C_SignRecover");
        init_name = "C_SignRecoverInit"; rv = p11.SignRecoverInit(s, &cm, k); break;
    case PKIOPS_XOP_VERIFY_RECOVER:
        if (!p11.VerifyRecoverInit || !p11.VerifyRecover) return missing(e, "C_VerifyRecover");
        init_name = "C_VerifyRecoverInit"; rv = p11.VerifyRecoverInit(s, &cm, k); break;
    default:
        return p11_fail(e, 1, "no such operation\n");
    }
    if (rv != CKR_OK) return fail_rv(e, init_name, rv);

    struct acc a = { 0 };
    int rc = 0;
    if (!multi) {
        switch (op) {
        case PKIOPS_XOP_DIGEST:
            rc = p11.Digest ? out_call(OF_DIGEST, s, in, in_len, 1, &a, e) : missing(e, "C_Digest");
            break;
        case PKIOPS_XOP_ENCRYPT: rc = out_call(OF_ENCRYPT, s, in, in_len, 1, &a, e); break;
        case PKIOPS_XOP_DECRYPT: rc = out_call(OF_DECRYPT, s, in, in_len, 1, &a, e); break;
        case PKIOPS_XOP_SIGN:    rc = out_call(OF_SIGN, s, in, in_len, 1, &a, e); break;
        case PKIOPS_XOP_SIGN_RECOVER: rc = out_call(OF_SIGN_RECOVER, s, in, in_len, 1, &a, e); break;
        case PKIOPS_XOP_VERIFY_RECOVER: rc = out_call(OF_VERIFY_RECOVER, s, sig, sig_len, 1, &a, e); break;
        case PKIOPS_XOP_VERIFY:
            if (!p11.Verify) { rc = missing(e, "C_Verify"); break; }
            rv = p11.Verify(s, (CK_BYTE *)(uintptr_t)in, (CK_ULONG)in_len,
                            (CK_BYTE *)(uintptr_t)sig, (CK_ULONG)sig_len);
            if (rv != CKR_OK) rc = fail_rv(e, "C_Verify", rv);
            break;
        }
    } else {
        /* Every part through ..Update, then ..Final. An empty input is one
         * empty part, so that the Update is still called. */
        size_t off = 0;
        do {
            size_t part = in_len - off < chunk ? in_len - off : chunk;
            const uint8_t *pp = in ? in + off : NULL;
            switch (op) {
            case PKIOPS_XOP_DIGEST:
                if (!p11.DigestUpdate) { rc = missing(e, "C_DigestUpdate"); break; }
                rv = p11.DigestUpdate(s, (CK_BYTE *)(uintptr_t)pp, (CK_ULONG)part);
                if (rv != CKR_OK) rc = fail_rv(e, "C_DigestUpdate", rv);
                break;
            case PKIOPS_XOP_SIGN:
                rv = p11.SignUpdate(s, (CK_BYTE *)(uintptr_t)pp, (CK_ULONG)part);
                if (rv != CKR_OK) rc = fail_rv(e, "C_SignUpdate", rv);
                break;
            case PKIOPS_XOP_VERIFY:
                rv = p11.VerifyUpdate(s, (CK_BYTE *)(uintptr_t)pp, (CK_ULONG)part);
                if (rv != CKR_OK) rc = fail_rv(e, "C_VerifyUpdate", rv);
                break;
            case PKIOPS_XOP_ENCRYPT:
                rc = p11.EncryptUpdate ? out_call(OF_ENCRYPT_UPDATE, s, pp, part, 0, &a, e)
                                       : missing(e, "C_EncryptUpdate");
                break;
            case PKIOPS_XOP_DECRYPT:
                rc = p11.DecryptUpdate ? out_call(OF_DECRYPT_UPDATE, s, pp, part, 0, &a, e)
                                       : missing(e, "C_DecryptUpdate");
                break;
            default:
                break;
            }
            off += part;
        } while (!rc && off < in_len);
        if (!rc) switch (op) {
            case PKIOPS_XOP_DIGEST:
                rc = p11.DigestFinal ? out_call(OF_DIGEST_FINAL, s, NULL, 0, 1, &a, e) : missing(e, "C_DigestFinal");
                break;
            case PKIOPS_XOP_SIGN:    rc = out_call(OF_SIGN_FINAL, s, NULL, 0, 1, &a, e); break;
            case PKIOPS_XOP_ENCRYPT:
                rc = p11.EncryptFinal ? out_call(OF_ENCRYPT_FINAL, s, NULL, 0, 1, &a, e) : missing(e, "C_EncryptFinal");
                break;
            case PKIOPS_XOP_DECRYPT:
                rc = p11.DecryptFinal ? out_call(OF_DECRYPT_FINAL, s, NULL, 0, 1, &a, e) : missing(e, "C_DecryptFinal");
                break;
            case PKIOPS_XOP_VERIFY:
                rv = p11.VerifyFinal(s, (CK_BYTE *)(uintptr_t)sig, (CK_ULONG)sig_len);
                if (rv != CKR_OK) rc = fail_rv(e, "C_VerifyFinal", rv);
                break;
            default:
                break;
        }
    }
    if (rc) { acc_drop(&a); return rc; }
    if (a.n) {
        *out = malloc(a.n);
        if (!*out) { acc_drop(&a); return p11_fail(e, 2, "out of memory\n"); }
        memcpy(*out, a.p, a.n);
        *out_len = a.n;
    }
    acc_drop(&a);
    return 0;
}

int pkiops_x_wrap(pkiops_handle session, struct p11_mech *m, pkiops_handle wrapping,
                  pkiops_handle key, uint8_t **out, size_t *out_len, struct p11_err *e) {
    *out = NULL; *out_len = 0;
    if (!p11.WrapKey) return missing(e, "C_WrapKey");
    CK_MECHANISM cm = ck_mech(m);
    CK_ULONG n = 0;
    CK_RV rv = p11.WrapKey((CK_SESSION_HANDLE)session, &cm, (CK_OBJECT_HANDLE)wrapping,
                           (CK_OBJECT_HANDLE)key, NULL, &n);
    if (rv != CKR_OK) return fail_rv(e, "C_WrapKey", rv);
    uint8_t *buf = malloc(n ? n : 1);
    if (!buf) return p11_fail(e, 2, "out of memory\n");
    rv = p11.WrapKey((CK_SESSION_HANDLE)session, &cm, (CK_OBJECT_HANDLE)wrapping,
                     (CK_OBJECT_HANDLE)key, buf, &n);
    if (rv != CKR_OK) { free(buf); return fail_rv(e, "C_WrapKey", rv); }
    *out = buf; *out_len = (size_t)n;
    return 0;
}

int pkiops_x_unwrap(pkiops_handle session, struct p11_mech *m, pkiops_handle unwrapping,
                    const uint8_t *wrapped, size_t len, const struct p11_tmpl *t,
                    pkiops_handle *key, struct p11_err *e) {
    if (!p11.UnwrapKey) return missing(e, "C_UnwrapKey");
    CK_ATTRIBUTE *a = ck_template(t, e);
    if (!a) return e->code;
    CK_MECHANISM cm = ck_mech(m);
    CK_OBJECT_HANDLE h = 0;
    CK_RV rv = p11.UnwrapKey((CK_SESSION_HANDLE)session, &cm, (CK_OBJECT_HANDLE)unwrapping,
                             (CK_BYTE *)(uintptr_t)wrapped, (CK_ULONG)len, a,
                             t ? (CK_ULONG)t->n : 0, &h);
    free(a);
    if (rv != CKR_OK) return fail_rv(e, "C_UnwrapKey", rv);
    *key = (pkiops_handle)h;
    return 0;
}

int pkiops_x_derive(pkiops_handle session, struct p11_mech *m, pkiops_handle base,
                    const struct p11_tmpl *t, pkiops_handle *key, struct p11_err *e) {
    if (!p11.DeriveKey) return missing(e, "C_DeriveKey");
    CK_ATTRIBUTE *a = ck_template(t, e);
    if (!a) return e->code;
    CK_MECHANISM cm = ck_mech(m);
    CK_OBJECT_HANDLE h = 0;
    CK_RV rv = p11.DeriveKey((CK_SESSION_HANDLE)session, &cm, (CK_OBJECT_HANDLE)base, a,
                             t ? (CK_ULONG)t->n : 0, &h);
    free(a);
    if (rv != CKR_OK) return fail_rv(e, "C_DeriveKey", rv);
    *key = (pkiops_handle)h;
    return 0;
}

int pkiops_x_generate_key(pkiops_handle session, struct p11_mech *m, const struct p11_tmpl *t,
                          pkiops_handle *key, struct p11_err *e) {
    if (!p11.GenerateKey) return missing(e, "C_GenerateKey");
    CK_ATTRIBUTE *a = ck_template(t, e);
    if (!a) return e->code;
    CK_MECHANISM cm = ck_mech(m);
    CK_OBJECT_HANDLE h = 0;
    CK_RV rv = p11.GenerateKey((CK_SESSION_HANDLE)session, &cm, a, t ? (CK_ULONG)t->n : 0, &h);
    free(a);
    if (rv != CKR_OK) return fail_rv(e, "C_GenerateKey", rv);
    *key = (pkiops_handle)h;
    return 0;
}

int pkiops_x_generate_pair(pkiops_handle session, struct p11_mech *m,
                           const struct p11_tmpl *pub_t, const struct p11_tmpl *priv_t,
                           pkiops_handle *pub, pkiops_handle *priv, struct p11_err *e) {
    CK_ATTRIBUTE *pa = ck_template(pub_t, e);
    if (!pa) return e->code;
    CK_ATTRIBUTE *va = ck_template(priv_t, e);
    if (!va) { free(pa); return e->code; }
    CK_MECHANISM cm = ck_mech(m);
    CK_OBJECT_HANDLE hp = 0, hv = 0;
    CK_RV rv = p11.GenerateKeyPair((CK_SESSION_HANDLE)session, &cm, pa, pub_t ? (CK_ULONG)pub_t->n : 0,
                                   va, priv_t ? (CK_ULONG)priv_t->n : 0, &hp, &hv);
    free(pa);
    free(va);
    if (rv != CKR_OK) return fail_rv(e, "C_GenerateKeyPair", rv);
    *pub = (pkiops_handle)hp;
    *priv = (pkiops_handle)hv;
    return 0;
}

int pkiops_x_random(pkiops_handle session, size_t n, uint8_t **out, struct p11_err *e) {
    *out = NULL;
    if (n == 0 || n > 1024UL * 1024UL) return p11_fail(e, 1, "from 1 byte to 1 MiB of random\n");
    uint8_t *buf = malloc(n);
    if (!buf) return p11_fail(e, 2, "out of memory\n");
    CK_RV rv = p11.GenerateRandom((CK_SESSION_HANDLE)session, buf, (CK_ULONG)n);
    if (rv != CKR_OK) { free(buf); return fail_rv(e, "C_GenerateRandom", rv); }
    *out = buf;
    return 0;
}

/* --- expert mode, stage 4: import and export (docs/fhsm-gui-expert-plan.md) --
 *
 * A key is imported as the standard writes it -- PKCS#11 v3.2 §6 -- not in a
 * module's own form: an RSA key by its eight components, an EC key by
 * CKA_EC_PARAMS and its scalar, an Edwards key by its RFC 8032 bytes, an
 * ML-DSA key by its FIPS 204 encoding and CKA_PARAMETER_SET. Any module that
 * takes C_CreateObject for keys takes these. */
#include <openssl/objects.h>
#include <openssl/pkcs12.h>

#define XI_CKA_PRIVATE          0x00000002UL
#define XI_CKA_CERTIFICATE_TYPE 0x00000080UL
#define XI_CKA_ISSUER           0x00000081UL
#define XI_CKA_SERIAL_NUMBER    0x00000082UL
#define XI_CKA_SUBJECT          0x00000101UL
#define XI_CKA_ID               0x00000102UL
#define XI_CKA_SENSITIVE        0x00000103UL
#define XI_CKA_ENCRYPT          0x00000104UL
#define XI_CKA_DECRYPT          0x00000105UL
#define XI_CKA_SIGN             0x00000108UL
#define XI_CKA_VERIFY           0x0000010AUL
#define XI_CKA_DERIVE           0x0000010CUL
#define XI_CKA_PUBLIC_KEY_INFO  0x00000129UL
#define XI_CKA_EXTRACTABLE      0x00000162UL
#define XI_CKC_X_509            0x00000000UL

static const uint8_t XI_OID_ED25519[] = { 0x06, 0x03, 0x2B, 0x65, 0x70 };
static const uint8_t XI_OID_ED448[]   = { 0x06, 0x03, 0x2B, 0x65, 0x71 };

/* One key, as the standard's attributes. Every buffer is malloc'd; the
 * private ones are wiped when freed. */
struct xi_key {
    CK_ULONG ckk;
    char what[48];
    uint8_t *params; size_t params_len;     /* CKA_EC_PARAMS */
    uint8_t *point; size_t point_len;       /* CKA_EC_POINT, a DER OCTET STRING */
    uint8_t *pubval; size_t pubval_len;     /* ML-DSA: the public CKA_VALUE */
    CK_ULONG pset;                          /* ML-DSA: CKA_PARAMETER_SET */
    uint8_t *rsa[8]; size_t rsa_len[8];     /* n, e, then d p q dp dq qinv */
    uint8_t *priv; size_t priv_len;         /* EC scalar, Edwards or ML-DSA bytes */
    uint8_t ski[20];                        /* the SHA-1 of the public key */
};

static void xi_key_free(struct xi_key *k) {
    free(k->params); free(k->point); free(k->pubval);
    for (int i = 0; i < 8; i++) {
        if (k->rsa[i]) { OPENSSL_cleanse(k->rsa[i], k->rsa_len[i]); free(k->rsa[i]); }
    }
    if (k->priv) { OPENSSL_cleanse(k->priv, k->priv_len); free(k->priv); }
    memset(k, 0, sizeof *k);
}

static uint8_t *xi_dup(const void *p, size_t n) {
    uint8_t *b = malloc(n ? n : 1);
    if (b && n) memcpy(b, p, n);
    return b;
}

/* A DER OCTET STRING around `p`: CKA_EC_POINT as the standard writes it. */
static uint8_t *xi_octets(const uint8_t *p, size_t n, size_t *out_len) {
    ASN1_OCTET_STRING *o = ASN1_OCTET_STRING_new();
    uint8_t *der = NULL, *b = NULL;
    int l = 0;
    if (o && ASN1_OCTET_STRING_set(o, p, (int)n) == 1) l = i2d_ASN1_OCTET_STRING(o, &der);
    if (l > 0) { b = xi_dup(der, (size_t)l); *out_len = (size_t)l; }
    OPENSSL_free(der);
    ASN1_OCTET_STRING_free(o);
    return b;
}

static int xi_bn(const EVP_PKEY *k, const char *name, uint8_t **out, size_t *len, size_t pad) {
    BIGNUM *bn = NULL;
    if (EVP_PKEY_get_bn_param(k, name, &bn) != 1 || !bn) return 0;
    size_t n = pad ? pad : (size_t)BN_num_bytes(bn);
    uint8_t *b = malloc(n ? n : 1);
    int ok = b && (pad ? BN_bn2binpad(bn, b, (int)n) == (int)n : BN_bn2bin(bn, b) == (int)n);
    BN_clear_free(bn);
    if (!ok) { free(b); return 0; }
    *out = b; *len = n;
    return 1;
}

static int xi_raw(const EVP_PKEY *k, int priv, uint8_t **out, size_t *len) {
    size_t n = 0;
    int ok = priv ? EVP_PKEY_get_raw_private_key(k, NULL, &n) : EVP_PKEY_get_raw_public_key(k, NULL, &n);
    if (ok != 1 || n == 0) return 0;
    uint8_t *b = malloc(n);
    if (!b) return 0;
    ok = priv ? EVP_PKEY_get_raw_private_key(k, b, &n) : EVP_PKEY_get_raw_public_key(k, b, &n);
    if (ok != 1) { OPENSSL_cleanse(b, n); free(b); return 0; }
    *out = b; *len = n;
    return 1;
}

/* The key's attributes; its private ones with `with_priv`. */
static int xi_key_of(EVP_PKEY *k, int with_priv, struct xi_key *x, struct p11_err *e) {
    memset(x, 0, sizeof *x);
    if (!ski_of(k, x->ski)) return p11_fail(e, 1, "the key's public half does not encode\n");
    if (EVP_PKEY_is_a(k, "RSA")) {
        static const char *const nm[8] = {
            OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_E, OSSL_PKEY_PARAM_RSA_D,
            OSSL_PKEY_PARAM_RSA_FACTOR1, OSSL_PKEY_PARAM_RSA_FACTOR2,
            OSSL_PKEY_PARAM_RSA_EXPONENT1, OSSL_PKEY_PARAM_RSA_EXPONENT2,
            OSSL_PKEY_PARAM_RSA_COEFFICIENT1 };
        x->ckk = CKK_RSA_;
        snprintf(x->what, sizeof x->what, "RSA %d bits", EVP_PKEY_get_bits(k));
        for (int i = 0; i < (with_priv ? 8 : 2); i++) {
            /* d is needed; the five CRT values the module can derive. */
            if (!xi_bn(k, nm[i], &x->rsa[i], &x->rsa_len[i], 0) && i < 3) {
                xi_key_free(x);
                return p11_fail(e, 1, "the RSA key has no %s\n", nm[i]);
            }
        }
        return 0;
    }
    if (EVP_PKEY_is_a(k, "EC")) {
        char group[80] = "";
        if (EVP_PKEY_get_utf8_string_param(k, OSSL_PKEY_PARAM_GROUP_NAME, group, sizeof group, NULL) != 1)
            return p11_fail(e, 1, "the EC key names no curve: an explicit curve is not imported\n");
        int nid = OBJ_txt2nid(group);
        if (nid == NID_undef) nid = EC_curve_nist2nid(group);
        ASN1_OBJECT *obj = nid == NID_undef ? NULL : OBJ_nid2obj(nid);
        uint8_t *der = NULL;
        int l = obj ? i2d_ASN1_OBJECT(obj, &der) : 0;
        if (l <= 0) return p11_fail(e, 1, "the curve %s has no object identifier here\n", group);
        x->params = xi_dup(der, (size_t)l);
        x->params_len = (size_t)l;
        OPENSSL_free(der);
        x->ckk = CKK_EC_;
        snprintf(x->what, sizeof x->what, "EC %.40s", group);
        uint8_t pt[200]; size_t pl = 0;
        EVP_PKEY_set_utf8_string_param(k, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
                                       OSSL_PKEY_EC_POINT_CONVERSION_FORMAT_UNCOMPRESSED);
        if (!x->params
            || EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, pt, sizeof pt, &pl) != 1
            || !(x->point = xi_octets(pt, pl, &x->point_len))) {
            xi_key_free(x);
            return p11_fail(e, 1, "the EC public point does not encode\n");
        }
        if (with_priv && !xi_bn(k, OSSL_PKEY_PARAM_PRIV_KEY, &x->priv, &x->priv_len,
                                (size_t)(EVP_PKEY_get_bits(k) + 7) / 8)) {
            xi_key_free(x);
            return p11_fail(e, 1, "the EC key has no private scalar\n");
        }
        return 0;
    }
    int ed25519 = EVP_PKEY_is_a(k, "ED25519"), ed448 = EVP_PKEY_is_a(k, "ED448");
    if (ed25519 || ed448) {
        x->ckk = CKK_EC_EDWARDS_;
        snprintf(x->what, sizeof x->what, "%s", ed25519 ? "Ed25519" : "Ed448");
        const uint8_t *oid = ed25519 ? XI_OID_ED25519 : XI_OID_ED448;
        x->params = xi_dup(oid, sizeof XI_OID_ED25519);
        x->params_len = sizeof XI_OID_ED25519;
        uint8_t *pub = NULL; size_t pl = 0;
        if (!x->params || !xi_raw(k, 0, &pub, &pl)
            || !(x->point = xi_octets(pub, pl, &x->point_len))) {
            free(pub);
            xi_key_free(x);
            return p11_fail(e, 1, "the Edwards public key does not encode\n");
        }
        free(pub);
        if (with_priv && !xi_raw(k, 1, &x->priv, &x->priv_len)) {
            xi_key_free(x);
            return p11_fail(e, 1, "the Edwards key has no private bytes\n");
        }
        return 0;
    }
    static const char *const mldsa[3] = { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };
    for (int i = 0; i < 3; i++) {
        if (!EVP_PKEY_is_a(k, mldsa[i])) continue;
        x->ckk = CKK_ML_DSA_;
        x->pset = (CK_ULONG)(i + 1);            /* CKP_ML_DSA_44, _65, _87 */
        snprintf(x->what, sizeof x->what, "%s", mldsa[i]);
        if (!xi_raw(k, 0, &x->pubval, &x->pubval_len)
            || (with_priv && !xi_raw(k, 1, &x->priv, &x->priv_len))) {
            xi_key_free(x);
            return p11_fail(e, 1, "the %s key does not encode: its private half may be a seed only\n",
                            mldsa[i]);
        }
        return 0;
    }
    return p11_fail(e, 1, "a %s key: this window imports RSA, EC, Ed25519, Ed448 and ML-DSA keys\n",
                    EVP_PKEY_get0_type_name(k) ? EVP_PKEY_get0_type_name(k) : "an unnamed");
}

#define XI_MAX 24
struct xi_t { CK_ATTRIBUTE a[XI_MAX]; CK_ULONG n; };

static void xi_add(struct xi_t *t, CK_ULONG type, const void *v, size_t len) {
    if (t->n < XI_MAX) t->a[t->n++] = (CK_ATTRIBUTE){ type, (void *)(uintptr_t)v, (CK_ULONG)len };
}

static const unsigned char XI_TRUE = 1, XI_FALSE = 0;
static const CK_ULONG XI_CLS_CERT = CKO_CERTIFICATE, XI_CLS_PUB = CKO_PUBLIC_KEY,
                      XI_CLS_PRIV = CKO_PRIVATE_KEY, XI_CERT_X509 = XI_CKC_X_509;

static void xi_head(struct xi_t *t, const CK_ULONG *cls, const struct pkiops_import_opts *o,
                    const uint8_t *id, size_t id_len) {
    xi_add(t, CKA_CLASS, cls, sizeof *cls);
    xi_add(t, CKA_TOKEN, o->token ? &XI_TRUE : &XI_FALSE, 1);
    if (o->label && *o->label) xi_add(t, CKA_LABEL, o->label, strlen(o->label));
    if (id_len) xi_add(t, XI_CKA_ID, id, id_len);
}

static void xi_pub_attrs(struct xi_t *t, const struct xi_key *x) {
    xi_add(t, CKA_KEY_TYPE_, &x->ckk, sizeof x->ckk);
    xi_add(t, XI_CKA_VERIFY, &XI_TRUE, 1);
    if (x->ckk == CKK_RSA_) {
        xi_add(t, XI_CKA_ENCRYPT, &XI_TRUE, 1);
        xi_add(t, CKA_MODULUS_, x->rsa[0], x->rsa_len[0]);
        xi_add(t, CKA_PUBLIC_EXPONENT_, x->rsa[1], x->rsa_len[1]);
    } else if (x->ckk == CKK_ML_DSA_) {
        xi_add(t, CKA_PARAMETER_SET_, &x->pset, sizeof x->pset);
        xi_add(t, CKA_VALUE, x->pubval, x->pubval_len);
    } else {
        xi_add(t, CKA_EC_PARAMS_, x->params, x->params_len);
        xi_add(t, CKA_EC_POINT_, x->point, x->point_len);
    }
}

static void xi_priv_attrs(struct xi_t *t, const struct xi_key *x, const struct pkiops_import_opts *o) {
    static const CK_ULONG rsa_type[8] = { CKA_MODULUS_, CKA_PUBLIC_EXPONENT_, 0x123, 0x124, 0x125,
                                          0x126, 0x127, 0x128 };   /* CKA_PRIVATE_EXPONENT .. COEFFICIENT */
    xi_add(t, CKA_KEY_TYPE_, &x->ckk, sizeof x->ckk);
    xi_add(t, XI_CKA_PRIVATE, &XI_TRUE, 1);
    xi_add(t, XI_CKA_SENSITIVE, o->sensitive ? &XI_TRUE : &XI_FALSE, 1);
    xi_add(t, XI_CKA_EXTRACTABLE, o->extractable ? &XI_TRUE : &XI_FALSE, 1);
    xi_add(t, XI_CKA_SIGN, &XI_TRUE, 1);
    if (x->ckk == CKK_RSA_) {
        xi_add(t, XI_CKA_DECRYPT, &XI_TRUE, 1);
        for (int i = 0; i < 8; i++)
            if (x->rsa[i]) xi_add(t, rsa_type[i], x->rsa[i], x->rsa_len[i]);
    } else if (x->ckk == CKK_ML_DSA_) {
        xi_add(t, CKA_PARAMETER_SET_, &x->pset, sizeof x->pset);
        xi_add(t, CKA_VALUE, x->priv, x->priv_len);
    } else {
        if (x->ckk == CKK_EC_) xi_add(t, XI_CKA_DERIVE, &XI_TRUE, 1);
        xi_add(t, CKA_EC_PARAMS_, x->params, x->params_len);
        xi_add(t, CKA_VALUE, x->priv, x->priv_len);
    }
}

static int xi_create(CK_SESSION_HANDLE s, struct xi_t *t, const char *what, CK_OBJECT_HANDLE *h,
                     struct p11_err *e) {
    CK_RV rv = p11.CreateObject(s, t->a, t->n, h);
    if (rv == CKR_OK) return 0;
    char fn[80];
    snprintf(fn, sizeof fn, "C_CreateObject, the %s", what);
    return fail_rv(e, fn, rv);
}

/* The key (its two halves) and the certificate, either of which may be
 * missing; all of them, or none: what was created is destroyed again when a
 * later object is refused. */
static int xi_import(CK_SESSION_HANDLE s, EVP_PKEY *k, X509 *c, const struct pkiops_import_opts *o,
                     struct pkiops_import_result *r, struct p11_err *e) {
    struct xi_key x;
    uint8_t ski[20];
    const uint8_t *id = o->id;
    size_t id_len = o->id_len;
    int have_key = 0, rc = 0;
    if (!p11.CreateObject) return missing(e, "C_CreateObject");
    if (k) {
        if (xi_key_of(k, 1, &x, e)) return e->code;
        have_key = 1;
        snprintf(r->what, sizeof r->what, "%s", x.what);
        if (!id_len) { id = x.ski; id_len = sizeof x.ski; }
    } else if (c) {
        EVP_PKEY *ck = X509_get0_pubkey(c);
        if (!id_len && ck && ski_of(ck, ski)) { id = ski; id_len = sizeof ski; }
    }
    CK_OBJECT_HANDLE hv = 0, hp = 0, hc = 0;
    uint8_t *subj = NULL, *iss = NULL, *ser = NULL, *der = NULL;
    if (have_key) {
        struct xi_t t = { .n = 0 };
        xi_head(&t, &XI_CLS_PRIV, o, id, id_len);
        xi_priv_attrs(&t, &x, o);
        if ((rc = xi_create(s, &t, "private key", &hv, e))) goto out;
        struct xi_t u = { .n = 0 };
        xi_head(&u, &XI_CLS_PUB, o, id, id_len);
        xi_pub_attrs(&u, &x);
        if ((rc = xi_create(s, &u, "public key", &hp, e))) goto out;
    }
    if (c) {
        int ls = i2d_X509_NAME(X509_get_subject_name(c), &subj);
        int li = i2d_X509_NAME(X509_get_issuer_name(c), &iss);
        int lr = i2d_ASN1_INTEGER(X509_get0_serialNumber(c), &ser);
        int ld = i2d_X509(c, &der);
        if (ls <= 0 || li <= 0 || lr <= 0 || ld <= 0) {
            rc = p11_fail(e, 1, "the certificate does not encode\n");
            goto out;
        }
        struct xi_t t = { .n = 0 };
        xi_head(&t, &XI_CLS_CERT, o, id, id_len);
        xi_add(&t, XI_CKA_CERTIFICATE_TYPE, &XI_CERT_X509, sizeof XI_CERT_X509);
        xi_add(&t, XI_CKA_SUBJECT, subj, (size_t)ls);
        xi_add(&t, XI_CKA_ISSUER, iss, (size_t)li);
        xi_add(&t, XI_CKA_SERIAL_NUMBER, ser, (size_t)lr);
        xi_add(&t, CKA_VALUE, der, (size_t)ld);
        if ((rc = xi_create(s, &t, "certificate", &hc, e))) goto out;
    }
    r->priv = (pkiops_handle)hv;
    r->pub = (pkiops_handle)hp;
    r->cert = (pkiops_handle)hc;
    r->id_len = id_len < sizeof r->id ? id_len : sizeof r->id;
    if (id_len) memcpy(r->id, id, r->id_len);
out:
    if (rc) {
        if (hp && p11.DestroyObject) p11.DestroyObject(s, hp);
        if (hv && p11.DestroyObject) p11.DestroyObject(s, hv);
    }
    OPENSSL_free(subj); OPENSSL_free(iss); OPENSSL_free(ser); OPENSSL_free(der);
    if (have_key) xi_key_free(&x);
    return rc;
}

int pkiops_x_import_p12(pkiops_handle session, const uint8_t *in, size_t len, const char *password,
                        const struct pkiops_import_opts *o, struct pkiops_import_result *r,
                        struct p11_err *e) {
    memset(r, 0, sizeof *r);
    const unsigned char *p = in;
    PKCS12 *p12 = len ? d2i_PKCS12(NULL, &p, (long)len) : NULL;
    if (!p12) return p11_fail(e, 1, "this is not a PKCS#12 file\n");
    EVP_PKEY *k = NULL;
    X509 *c = NULL;
    STACK_OF(X509) *ca = NULL;
    int ok = PKCS12_parse(p12, password ? password : "", &k, &c, &ca);
    PKCS12_free(p12);
    if (!ok)
        return p11_fail(e, 1, "the PKCS#12 file does not open: the password is wrong, or it is "
                              "encrypted with RC2 or 3DES, which OpenSSL 3 keeps in its legacy "
                              "provider\n");
    r->others = ca ? (size_t)sk_X509_num(ca) : 0;
    sk_X509_pop_free(ca, X509_free);
    int rc = (k || c) ? xi_import((CK_SESSION_HANDLE)session, k, c, o, r, e)
                      : p11_fail(e, 1, "the PKCS#12 file holds neither a key nor a certificate\n");
    EVP_PKEY_free(k);
    X509_free(c);
    return rc;
}

/* DER, or the first PEM block of the kind. */
static int xi_is_pem(const uint8_t *in, size_t len) {
    for (size_t i = 0; i + 5 <= len && i < 4096; i++)
        if (!memcmp(in + i, "-----", 5)) return 1;
    return 0;
}

int pkiops_x_import_cert(pkiops_handle session, const uint8_t *in, size_t len,
                         const struct pkiops_import_opts *o, pkiops_handle *cert, struct p11_err *e) {
    X509 *c = NULL;
    if (xi_is_pem(in, len)) {
        BIO *b = BIO_new_mem_buf(in, (int)len);
        c = b ? PEM_read_bio_X509(b, NULL, NULL, NULL) : NULL;
        BIO_free(b);
    } else {
        const unsigned char *p = in;
        c = d2i_X509(NULL, &p, (long)len);
    }
    if (!c) return p11_fail(e, 1, "this is not an X.509 certificate, DER or PEM\n");
    struct pkiops_import_result r = { 0 };
    int rc = xi_import((CK_SESSION_HANDLE)session, NULL, c, o, &r, e);
    X509_free(c);
    if (!rc) *cert = r.cert;
    return rc;
}

int pkiops_x_import_pubkey(pkiops_handle session, const uint8_t *in, size_t len,
                           const struct pkiops_import_opts *o, pkiops_handle *pub,
                           char *what, size_t what_cap, struct p11_err *e) {
    EVP_PKEY *k = NULL;
    if (xi_is_pem(in, len)) {
        BIO *b = BIO_new_mem_buf(in, (int)len);
        k = b ? PEM_read_bio_PUBKEY(b, NULL, NULL, NULL) : NULL;
        BIO_free(b);
    } else {
        const unsigned char *p = in;
        k = d2i_PUBKEY(NULL, &p, (long)len);
    }
    if (!k) return p11_fail(e, 1, "this is not a public key (SubjectPublicKeyInfo), DER or PEM\n");
    if (!p11.CreateObject) { EVP_PKEY_free(k); return missing(e, "C_CreateObject"); }
    struct xi_key x;
    int rc = xi_key_of(k, 0, &x, e);
    EVP_PKEY_free(k);
    if (rc) return rc;
    if (what && what_cap) snprintf(what, what_cap, "%s", x.what);
    const uint8_t *id = o->id_len ? o->id : x.ski;
    size_t id_len = o->id_len ? o->id_len : sizeof x.ski;
    struct xi_t t = { .n = 0 };
    xi_head(&t, &XI_CLS_PUB, o, id, id_len);
    xi_pub_attrs(&t, &x);
    CK_OBJECT_HANDLE h = 0;
    rc = xi_create((CK_SESSION_HANDLE)session, &t, "public key", &h, e);
    xi_key_free(&x);
    if (!rc) *pub = (pkiops_handle)h;
    return rc;
}

/* One attribute, or nothing when the module has none: no error. */
static int xi_try_attr(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ULONG type,
                       uint8_t **val, size_t *len) {
    struct p11_err ignored;
    *val = NULL; *len = 0;
    if (get_attr(s, h, type, val, len, &ignored)) return 0;
    if (*len == 0) { free(*val); *val = NULL; return 0; }
    return 1;
}

static EVP_PKEY *xi_from_params(const char *type, OSSL_PARAM_BLD *b) {
    EVP_PKEY *k = NULL;
    OSSL_PARAM *pa = OSSL_PARAM_BLD_to_param(b);
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
    if (!pa || !c || EVP_PKEY_fromdata_init(c) != 1
        || EVP_PKEY_fromdata(c, &k, EVP_PKEY_PUBLIC_KEY, pa) != 1) k = NULL;
    OSSL_PARAM_free(pa);
    EVP_PKEY_CTX_free(c);
    return k;
}

/* A public key's SubjectPublicKeyInfo, from the standard's attributes. */
static int xi_spki(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, uint8_t **der, size_t *der_len,
                   struct p11_err *e) {
    CK_ULONG kt = 0;
    if (get_ulong(s, h, CKA_KEY_TYPE_, &kt, e)) return e->code;
    uint8_t *v1 = NULL, *v2 = NULL; size_t n1 = 0, n2 = 0;
    EVP_PKEY *k = NULL;
    int rc = 0;
    if (kt == CKK_RSA_) {
        if (get_attr(s, h, CKA_MODULUS_, &v1, &n1, e) || get_attr(s, h, CKA_PUBLIC_EXPONENT_, &v2, &n2, e)) {
            rc = e->code; goto out;
        }
        BIGNUM *bn_n = BN_bin2bn(v1, (int)n1, NULL), *bn_e = BN_bin2bn(v2, (int)n2, NULL);
        OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
        if (bn_n && bn_e && b && OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_N, bn_n)
            && OSSL_PARAM_BLD_push_BN(b, OSSL_PKEY_PARAM_RSA_E, bn_e))
            k = xi_from_params("RSA", b);
        OSSL_PARAM_BLD_free(b); BN_free(bn_n); BN_free(bn_e);
    } else if (kt == CKK_EC_ || kt == CKK_EC_EDWARDS_) {
        if (get_attr(s, h, CKA_EC_PARAMS_, &v1, &n1, e) || get_attr(s, h, CKA_EC_POINT_, &v2, &n2, e)) {
            rc = e->code; goto out;
        }
        const uint8_t *pt = NULL;
        if (kt == CKK_EC_EDWARDS_) {
            /* The OID, or the PrintableString "edwards448" v3.0 also allows. */
            int is448 = (n1 == sizeof XI_OID_ED448 && !memcmp(v1, XI_OID_ED448, n1))
                     || (n1 == 12 && v1[0] == 0x13 && !memcmp(v1 + 2, "edwards448", 10));
            size_t raw = is448 ? 57 : 32;
            if (point_of(v2, n2, raw, &pt))
                k = EVP_PKEY_new_raw_public_key_ex(NULL, is448 ? "ED448" : "ED25519", NULL, pt, raw);
        } else {
            const unsigned char *p = v1;
            ASN1_OBJECT *obj = d2i_ASN1_OBJECT(NULL, &p, (long)n1);
            int nid = obj ? OBJ_obj2nid(obj) : NID_undef;
            ASN1_OBJECT_free(obj);
            EC_GROUP *g = nid != NID_undef ? EC_GROUP_new_by_curve_name(nid) : NULL;
            size_t raw = g ? 1 + 2 * (((size_t)EC_GROUP_get_degree(g) + 7) / 8) : 0;
            EC_GROUP_free(g);
            if (!raw) { rc = p11_fail(e, 1, "CKA_EC_PARAMS names no curve OpenSSL knows\n"); goto out; }
            OSSL_PARAM_BLD *b = OSSL_PARAM_BLD_new();
            if (point_of(v2, n2, raw, &pt) && b
                && OSSL_PARAM_BLD_push_utf8_string(b, OSSL_PKEY_PARAM_GROUP_NAME, OBJ_nid2sn(nid), 0)
                && OSSL_PARAM_BLD_push_octet_string(b, OSSL_PKEY_PARAM_PUB_KEY, pt, raw))
                k = xi_from_params("EC", b);
            OSSL_PARAM_BLD_free(b);
        }
    } else if (kt == CKK_ML_DSA_) {
        CK_ULONG ps = 0;
        if (get_ulong(s, h, CKA_PARAMETER_SET_, &ps, e) || get_attr(s, h, CKA_VALUE, &v1, &n1, e)) {
            rc = e->code; goto out;
        }
        const char *nm = ps == 1 ? "ML-DSA-44" : ps == 2 ? "ML-DSA-65" : ps == 3 ? "ML-DSA-87" : NULL;
        if (nm) k = EVP_PKEY_new_raw_public_key_ex(NULL, nm, NULL, v1, n1);
    } else {
        const char *nm = p11_ckk_name((unsigned long)kt);
        rc = p11_fail(e, 1, "a %s key: export builds RSA, EC, Edwards and ML-DSA public keys\n",
                      nm ? nm : "vendor");
        goto out;
    }
    if (!k) { rc = p11_fail(e, 1, "the public key's attributes do not make a key\n"); goto out; }
    {
        uint8_t *d = NULL;
        int dl = i2d_PUBKEY(k, &d);
        if (dl <= 0 || !(*der = xi_dup(d, (size_t)dl))) {
            OPENSSL_free(d);
            rc = p11_fail(e, 2, "the public key does not encode\n");
            goto out;
        }
        *der_len = (size_t)dl;
        OPENSSL_free(d);
    }
out:
    EVP_PKEY_free(k); free(v1); free(v2);
    return rc;
}

int pkiops_x_export(pkiops_handle session, pkiops_handle object, uint8_t **out, size_t *len,
                    const char **pem_label, struct p11_err *e) {
    CK_SESSION_HANDLE s = (CK_SESSION_HANDLE)session;
    CK_OBJECT_HANDLE h = (CK_OBJECT_HANDLE)object;
    *out = NULL; *len = 0; *pem_label = NULL;
    CK_ULONG cls = 0;
    if (get_ulong(s, h, CKA_CLASS, &cls, e)) return e->code;
    if (cls == CKO_CERTIFICATE) {
        if (get_attr(s, h, CKA_VALUE, out, len, e)) return e->code;
        *pem_label = "CERTIFICATE";
        return 0;
    }
    if (cls == CKO_PUBLIC_KEY || cls == CKO_PRIVATE_KEY) {
        /* CKA_PUBLIC_KEY_INFO, when the module keeps it: on a private key,
         * the one way to its public half. */
        uint8_t *v = NULL; size_t n = 0;
        if (xi_try_attr(s, h, XI_CKA_PUBLIC_KEY_INFO, &v, &n)) {
            const unsigned char *p = v;
            EVP_PKEY *k = d2i_PUBKEY(NULL, &p, (long)n);
            EVP_PKEY_free(k);
            if (k) { *out = v; *len = n; *pem_label = "PUBLIC KEY"; return 0; }
            free(v);
        }
        if (cls == CKO_PRIVATE_KEY)
            return p11_fail(e, 1, "a private key leaves a module wrapped, not exported; and this "
                                  "one has no CKA_PUBLIC_KEY_INFO: export its public key object\n");
        int rc = xi_spki(s, h, out, len, e);
        if (!rc) *pem_label = "PUBLIC KEY";
        return rc;
    }
    const char *nm = p11_cko_name((unsigned long)cls);
    return p11_fail(e, 1, "a %s: export takes a certificate or a public key; a secret key leaves "
                          "the module wrapped (Operations tab)\n", nm ? nm : "vendor object");
}
