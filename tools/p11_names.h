/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * tools/p11_names.h --- the names of PKCS#11 constants, for people.
 *
 *  docs/fhsm-gui-expert-plan.md, stage 1. Expert mode shows what a module
 *  answers, and a person reads CKM_AES_GCM, not 0x1087. The tables are
 *  standard PKCS#11 v3.2 plus the one vendor mechanism FreeHSM defines; they
 *  hold no module-specific meaning, so they name the constants of any module.
 *
 *  A second copy of the mechanism numbers is safe only while something
 *  compares them: tests/test_p11_names.c checks every CKM_* the module's
 *  generated header defines against p11_ckm_name.
 *
 *  Every function returns NULL for a value it does not know; the caller
 *  prints the number.
 * ========================================================================= */
#ifndef FHSM_TOOLS_P11_NAMES_H
#define FHSM_TOOLS_P11_NAMES_H

#include <stddef.h>

const char *p11_ckm_name(unsigned long mechanism);
const char *p11_ckr_name(unsigned long rv);
const char *p11_cka_name(unsigned long attribute);
const char *p11_ckk_name(unsigned long key_type);
const char *p11_cko_name(unsigned long object_class);
const char *p11_cks_name(unsigned long session_state);
const char *p11_cku_name(unsigned long user_type);
const char *p11_ckc_name(unsigned long certificate_type);

/* By name, for a template a person types: 0 and *out set, or -1. Exact,
 * with or without the prefix ("CKA_LABEL" or "LABEL"). */
int p11_cka_parse(const char *name, unsigned long *out);
int p11_ckm_parse(const char *name, unsigned long *out);
/* Any constant a CK_ULONG attribute holds, by its full name: CKO_*, CKK_*,
 * CKC_*, CKM_*. */
int p11_const_parse(const char *name, unsigned long *out);

/* For walking a table: the i-th entry, or NULL past the end. */
const char *p11_ckm_at(size_t i, unsigned long *value);
const char *p11_cka_at(size_t i, unsigned long *value);

/* Which flags word a set of flags belongs to. */
enum p11_flags_kind {
    P11_FLAGS_INFO,         /* CK_INFO: none defined */
    P11_FLAGS_SLOT,         /* CK_SLOT_INFO */
    P11_FLAGS_TOKEN,        /* CK_TOKEN_INFO */
    P11_FLAGS_SESSION,      /* CK_SESSION_INFO */
    P11_FLAGS_MECHANISM     /* CK_MECHANISM_INFO */
};

/* "CKF_RNG | CKF_LOGIN_REQUIRED | 0x80000000" into `out`: every known bit by
 * name, whatever is left as a number, "none" for 0. Returns `out`. */
char *p11_flags_text(enum p11_flags_kind kind, unsigned long flags, char *out, size_t cap);

#endif /* FHSM_TOOLS_P11_NAMES_H */
