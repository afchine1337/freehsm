/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * tools/p11_mech.h --- a mechanism and its parameter, as a person types them
 * (docs/fhsm-gui-expert-plan.md, stage 3).
 *
 *  The mechanism is a name, CKM_AES_GCM or AES_GCM, or a number. Its
 *  parameter is typed as a template is: one field per line, "name = value",
 *  "#" for a comment. What the fields are depends on the mechanism's family:
 *
 *    family            mechanisms                     fields
 *    ----------------  -----------------------------  ---------------------
 *    iv                *_CBC, *_CBC_PAD, *_CTS,       iv (required)
 *                      *_OFB, *_CFB*, CKM_AES_XTS
 *    key wrap          CKM_AES_KEY_WRAP(_PAD, _KWP)   iv (optional)
 *    CK_GCM_PARAMS     CKM_AES_GCM, CKM_AES_GMAC      iv, aad, tag_bits (128),
 *                                                     iv_bits (iv's length)
 *    CK_CCM_PARAMS     *_CCM                          nonce, aad, mac_len (16),
 *                                                     data_len (the data's)
 *    CK_AES_CTR_PARAMS *_CTR                          cb (16 bytes),
 *                                                     counter_bits (128)
 *    ChaCha20-Poly1305 CKM_CHACHA20_POLY1305          nonce, aad
 *    CK_RSA_PKCS_PSS   *_PSS                          hash, mgf, salt_len
 *    CK_RSA_PKCS_OAEP  CKM_RSA_PKCS_OAEP              hash, mgf, label
 *    CK_ECDH1_DERIVE   CKM_ECDH1_(COFACTOR_)DERIVE    public (required),
 *                                                     kdf (CKD_NULL), shared
 *    CK_EDDSA_PARAMS   CKM_EDDSA                      ph (false), context
 *    CK_SIGN_ADDITIONAL_CONTEXT  ML-DSA, SLH-DSA      hedge, context
 *    CK_HKDF_PARAMS    CKM_HKDF_DERIVE, _DATA         prf (CKM_SHA256),
 *                                                     extract, expand (true),
 *                                                     salt or salt_key, info
 *    CK_MAC_GENERAL    *_GENERAL                      length (required)
 *    CK_KMAC_PARAMS    CKM_KMAC128, CKM_KMAC256       length (32 or 64),
 *                                                     customization,
 *                                                     key (the operation's)
 *
 *  Bytes are typed as an attribute's: hex, hex:..., "text", file:/path.
 *  Numbers and constants by name or number: hash = CKM_SHA384,
 *  mgf = CKG_MGF1_SHA384, kdf = CKD_SHA256_KDF, hedge = CKH_DETERMINISTIC_REQUIRED.
 *  For PSS and OAEP the hash defaults to the mechanism's own (SHA-256 for the
 *  bare ones), the MGF to MGF1 with that hash, the salt to the hash's length.
 *  EdDSA, ML-DSA and SLH-DSA send no parameter at all when no field is given.
 *
 *  And, for every mechanism, "raw = ..." sends those bytes as the parameter
 *  and nothing else: the escape hatch for a family not listed here, or for a
 *  malformed parameter on purpose.
 *
 *  The parameter is built in this process's own layout -- CK_ULONG and
 *  pointer sizes, alignment -- as the module, loaded in the same process,
 *  reads it.
 * ========================================================================= */
#ifndef FHSM_TOOLS_P11_MECH_H
#define FHSM_TOOLS_P11_MECH_H

#include <stddef.h>

enum p11_mech_family {
    P11_FAM_NONE = 0,
    P11_FAM_IV,
    P11_FAM_IV_OPT,
    P11_FAM_GCM,
    P11_FAM_CCM,
    P11_FAM_CTR,
    P11_FAM_CHACHA_POLY,
    P11_FAM_PSS,
    P11_FAM_OAEP,
    P11_FAM_ECDH,
    P11_FAM_EDDSA,
    P11_FAM_SIGN_CTX,
    P11_FAM_HKDF,
    P11_FAM_MAC_GENERAL,
    P11_FAM_KMAC
};

#define P11_MECH_BUFS 4

struct p11_mech {
    unsigned long        type;
    void                *param;    /* NULL: no parameter */
    size_t               param_len;
    enum p11_mech_family family;
    int                  raw;      /* the parameter is "raw = ...", as given */
    int                  data_len_typed; /* CCM: data_len was given */
    int                  key_typed;      /* KMAC: key was given */
    /* What the parameter points into; owned, wiped when freed. */
    unsigned char       *buf[P11_MECH_BUFS];
    size_t               buf_len[P11_MECH_BUFS];
};

enum p11_mech_family p11_mech_family_of(unsigned long type);

/* The mechanism (name or number) and its parameter text, which may be NULL
 * or empty. 0, or -1 with "line N: why" in `err`; on failure *out is empty. */
int  p11_mech_parse(const char *mech, const char *params, struct p11_mech *out,
                    char *err, size_t cap);
void p11_mech_free(struct p11_mech *m);

/* CK_CCM_PARAMS needs the data's length; the operation sets it, unless the
 * person typed data_len. */
void p11_mech_set_data_len(struct p11_mech *m, size_t len);

/* CK_KMAC_PARAMS names the key too; the operation sets it, unless the person
 * typed key. */
void p11_mech_set_key(struct p11_mech *m, unsigned long key);

/* What is sent, for the window: "CK_GCM_PARAMS { iv 12 bytes, aad 20 bytes,
 * tag 128 bits }". Lengths and constants, never a byte of the values. */
char *p11_mech_describe(const struct p11_mech *m, char *out, size_t cap);

/* The fields a mechanism's family takes, one line, for the window. */
const char *p11_mech_help(unsigned long type);

#endif /* FHSM_TOOLS_P11_MECH_H */
