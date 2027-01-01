/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * tools/p11_template.h --- attribute templates as a person types and reads
 * them (docs/fhsm-gui-expert-plan.md, stage 2).
 *
 *  One attribute per line, "NAME = value", the value read according to what
 *  the attribute holds:
 *
 *    CKA_CLASS = CKO_SECRET_KEY          a CK_ULONG: a constant's name, or a
 *    CKA_VALUE_LEN = 32                  number (decimal or 0x...)
 *    CKA_TOKEN = true                    a CK_BBOOL: true/false, yes/no, 1/0
 *    CKA_LABEL = my key                  UTF-8 text, bare or "quoted"
 *    CKA_START_DATE = 2026-12-14         a CK_DATE, or empty
 *    CKA_ALLOWED_MECHANISMS = CKM_AES_GCM, CKM_AES_KEY_WRAP
 *    CKA_EC_PARAMS = prime256v1          a curve's name or OID, as DER
 *    CKA_ID = a1b2c3                     bytes: hex digits
 *
 *  and, for any attribute, "hex:..." for the bytes as given, and
 *  "file:/path" for a file's contents (a certificate's DER, at most 1 MiB).
 *  "CKA_" may be left out. "#" starts a comment; blank lines are skipped.
 *
 *  The reverse, p11_attr_text, shows a value the same way, so that what the
 *  window shows can be copied back into a template.
 *
 *  Values are wiped when freed: a template may hold a key.
 * ========================================================================= */
#ifndef FHSM_TOOLS_P11_TEMPLATE_H
#define FHSM_TOOLS_P11_TEMPLATE_H

#include <stddef.h>

struct p11_attr {
    unsigned long  type;
    unsigned char *value;       /* malloc'd; NULL when len is 0 */
    size_t         len;
};

struct p11_tmpl {
    struct p11_attr *a;
    size_t           n;
};

/* 0, or -1 with "line N: why" in `err`. On failure *out is empty. */
int  p11_tmpl_parse(const char *text, struct p11_tmpl *out, char *err, size_t cap);
void p11_tmpl_free(struct p11_tmpl *t);

/* What kind of value an attribute holds. */
enum p11_attr_kind {
    P11_KIND_BYTES = 0,
    P11_KIND_BOOL,
    P11_KIND_ULONG,
    P11_KIND_STRING,
    P11_KIND_DATE,
    P11_KIND_MECHS,             /* an array of CK_MECHANISM_TYPE */
    P11_KIND_DER_NAME,          /* an X.509 Name */
    P11_KIND_EC_PARAMS,         /* a curve OID, DER */
    P11_KIND_TEMPLATE           /* an array of CK_ATTRIBUTE: read, not typed */
};
enum p11_attr_kind p11_attr_kind_of(unsigned long type);

/* An attribute whose value is a key's secret, or part of it, when the object
 * is a private or secret key: CKA_VALUE, CKA_PRIVATE_EXPONENT, the primes,
 * exponents and coefficient, CKA_SEED. */
int p11_attr_is_secret(unsigned long type);

/* The value as a person reads it -- and as p11_tmpl_parse takes it back,
 * where the kind allows. Long byte strings are cut, with their length.
 * Returns `out`. */
char *p11_attr_text(unsigned long type, const unsigned char *v, size_t len,
                    char *out, size_t cap);

/* Bytes alone, as any attribute's value is typed: hex digits (with spaces
 * or colons), "hex:...", "quoted text", "file:/path" (at most 1 MiB), or
 * nothing. 0, or -1 with the reason in `err`; *out is malloc'd, NULL when
 * empty. */
int p11_bytes_parse(const char *text, unsigned char **out, size_t *len,
                    char *err, size_t cap);

#endif /* FHSM_TOOLS_P11_TEMPLATE_H */
