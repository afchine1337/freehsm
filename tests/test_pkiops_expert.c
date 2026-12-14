/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_pkiops_expert.c --- the module, slot, token, mechanism and session
 * calls of fhsm-gui's expert mode, through pkiops
 * (docs/fhsm-gui-expert-plan.md, stage 1).
 *
 *   (1) C_GetInfo and C_GetSlotInfo answer, and their text fields arrive
 *       trimmed
 *   (2) the token's flags say what happened to it: not initialised, then
 *       initialised with a user PIN
 *   (3) every mechanism the slot lists is described, and AES-GCM's flags
 *       include encrypt and decrypt
 *   (4) session states follow the standard: read-only public, read-write
 *       public, read-write user after C_Login, back after C_Logout
 *   (5) C_SetPIN changes the user PIN: the old one is refused, the new one
 *       logs in
 *   (6) C_CloseAllSessions, then C_InitPIN as the Security Officer: the PIN
 *       it sets logs in
 *   (7) a closed session is refused by name, CKR_SESSION_HANDLE_INVALID
 *   (8) the call log names the new calls, and holds none of the four PINs
 * ========================================================================= */
#include "pkiops.h"
#include "p11_names.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

#define SO_PIN    "So-Pin-Ex7731"
#define USER_PIN  "Us-Pin-Ex1q2W"
#define USER_PIN2 "Us-Pin-Ex9z8Y"
#define USER_PIN3 "Us-Pin-Ex4k4K"

#define CKS_RO_PUBLIC_SESSION 0UL
#define CKS_RW_PUBLIC_SESSION 2UL
#define CKS_RW_USER_FUNCTIONS 3UL
#define CKS_RW_SO_FUNCTIONS   4UL
#define CKF_RW_SESSION        0x2UL
#define CKF_SERIAL_SESSION    0x4UL
#define CKF_TOKEN_INITIALIZED    0x400UL
#define CKF_USER_PIN_INITIALIZED 0x008UL
#define CKF_ENCRYPT 0x100UL
#define CKF_DECRYPT 0x200UL
#define CKM_AES_GCM 0x1087UL

static char   g_rec[512][200];
static size_t g_n;
static void collect(const struct pkiops_call *c, void *ctx) {
    (void)ctx;
    if (g_n < sizeof g_rec / sizeof g_rec[0])
        snprintf(g_rec[g_n++], sizeof g_rec[0], "%s %s", c->fn, c->args);
}
static int logged(const char *fn) {
    for (size_t i = 0; i < g_n; i++) if (!strncmp(g_rec[i], fn, strlen(fn))) return 1;
    return 0;
}
static int log_has(const char *text) {
    for (size_t i = 0; i < g_n; i++) if (strstr(g_rec[i], text)) return 1;
    return 0;
}
static const uint8_t *P(const char *s) { return (const uint8_t *)s; }

static int state_is(pkiops_handle s, unsigned long want) {
    struct pkiops_session_info si;
    struct p11_err e;
    return pkiops_session_info(s, &si, &e) == 0 && si.state == want;
}

int main(void) {
    struct p11_err e;
    printf("pkiops: expert mode, module and sessions\n\n");

    pkiops_set_call_log(collect, NULL);
    if (pkiops_load("./libfreehsm.so", &e)) { fprintf(stderr, "load: %s", e.msg); return 2; }

    /* (1) */
    struct pkiops_module_info mi;
    ok(pkiops_module_info(&mi, &e) == 0 && mi.cryptoki_major >= 2 && mi.manufacturer[0]
       && mi.manufacturer[strlen(mi.manufacturer) - 1] != ' ',
       "C_GetInfo: a Cryptoki version and a trimmed manufacturer");
    printf("    Cryptoki %u.%u, %s, \"%s\" %u.%u\n", mi.cryptoki_major, mi.cryptoki_minor,
           mi.manufacturer, mi.description, mi.library_major, mi.library_minor);

    struct pkiops_slot *sl = NULL; size_t ns = 0;
    if (pkiops_slots(&sl, &ns, &e) || ns == 0) { fprintf(stderr, "slots: %s", e.msg); return 2; }
    pkiops_handle slot = sl[0].id;
    free(sl);
    struct pkiops_slot_info si;
    ok(pkiops_slot_info(slot, &si, &e) == 0 && si.description[0]
       && si.description[strlen(si.description) - 1] != ' ',
       "C_GetSlotInfo: a trimmed description");

    /* (2) */
    struct pkiops_token_details td;
    ok(pkiops_token_details(slot, &td, &e) == 0 && !(td.flags & CKF_TOKEN_INITIALIZED),
       "a fresh token is not CKF_TOKEN_INITIALIZED");
    if (pkiops_token_init(slot, P(SO_PIN), strlen(SO_PIN), P(USER_PIN), strlen(USER_PIN),
                          "expert", &e)) {
        fprintf(stderr, "token init: %s", e.msg); return 2;
    }
    ok(pkiops_token_details(slot, &td, &e) == 0
       && (td.flags & CKF_TOKEN_INITIALIZED) && (td.flags & CKF_USER_PIN_INITIALIZED)
       && !strcmp(td.label, "expert") && td.min_pin <= td.max_pin,
       "initialised: both flags, its label, sane PIN bounds");

    /* (3) */
    struct pkiops_mechanism *mv = NULL; size_t nm = 0;
    ok(pkiops_mechanisms(slot, &mv, &nm, &e) == 0 && nm > 10, "C_GetMechanismList lists them");
    size_t undescribed = 0; int gcm = 0;
    for (size_t i = 0; i < nm; i++) {
        if (mv[i].info_rv != 0) undescribed++;
        if (mv[i].type == CKM_AES_GCM)
            gcm = (mv[i].flags & CKF_ENCRYPT) && (mv[i].flags & CKF_DECRYPT)
                  && mv[i].min_key <= mv[i].max_key;
    }
    printf("    %zu mechanisms, %zu without a description\n", nm, undescribed);
    ok(undescribed == 0, "C_GetMechanismInfo describes every one of them");
    ok(gcm, "CKM_AES_GCM: encrypt, decrypt, and key sizes in order");
    free(mv);

    /* (4) */
    pkiops_handle ro = 0, rw = 0;
    ok(pkiops_session_open(slot, 0, &ro, &e) == 0 && state_is(ro, CKS_RO_PUBLIC_SESSION),
       "a read-only session is CKS_RO_PUBLIC_SESSION");
    struct pkiops_session_info ssi;
    ok(pkiops_session_info(ro, &ssi, &e) == 0 && ssi.slot == slot
       && (ssi.flags & CKF_SERIAL_SESSION) && !(ssi.flags & CKF_RW_SESSION),
       "  its slot, and CKF_SERIAL_SESSION without CKF_RW_SESSION");
    ok(pkiops_session_open(slot, 1, &rw, &e) == 0 && state_is(rw, CKS_RW_PUBLIC_SESSION),
       "a read-write session is CKS_RW_PUBLIC_SESSION");
    ok(pkiops_login(rw, 1, P(USER_PIN), strlen(USER_PIN), &e) == 0
       && state_is(rw, CKS_RW_USER_FUNCTIONS),
       "after C_Login as the user: CKS_RW_USER_FUNCTIONS");

    /* (5) */
    ok(pkiops_set_pin(rw, P(USER_PIN), strlen(USER_PIN), P(USER_PIN2), strlen(USER_PIN2), &e) == 0,
       "C_SetPIN changes the user PIN");
    ok(pkiops_logout(rw, &e) == 0 && state_is(rw, CKS_RW_PUBLIC_SESSION),
       "after C_Logout: CKS_RW_PUBLIC_SESSION again");
    ok(pkiops_login(rw, 1, P(USER_PIN), strlen(USER_PIN), &e) != 0
       && strstr(e.msg, "C_Login failed"),
       "the old PIN is refused, and the refusal says which call");
    printf("    %s", e.msg);
    ok(pkiops_login(rw, 1, P(USER_PIN2), strlen(USER_PIN2), &e) == 0, "the new PIN logs in");
    pkiops_logout(rw, &e);

    /* (6) */
    ok(pkiops_session_close_all(slot, &e) == 0, "C_CloseAllSessions");
    ok(pkiops_session_info(ro, &ssi, &e) != 0 && strstr(e.msg, "CKR_SESSION_HANDLE_INVALID"),
       "  the sessions it closed are gone, refused by name");
    pkiops_handle so = 0;
    ok(pkiops_session_open(slot, 1, &so, &e) == 0
       && pkiops_login(so, 0, P(SO_PIN), strlen(SO_PIN), &e) == 0
       && state_is(so, CKS_RW_SO_FUNCTIONS),
       "the Security Officer logs in: CKS_RW_SO_FUNCTIONS");
    ok(pkiops_init_pin(so, P(USER_PIN3), strlen(USER_PIN3), &e) == 0, "C_InitPIN as the SO");
    pkiops_logout(so, &e);
    ok(pkiops_login(so, 1, P(USER_PIN3), strlen(USER_PIN3), &e) == 0,
       "the PIN the SO set logs the user in");
    pkiops_logout(so, &e);

    /* (7) */
    ok(pkiops_session_close_e(so, &e) == 0, "C_CloseSession");
    ok(pkiops_session_close_e(so, &e) != 0 && strstr(e.msg, "CKR_SESSION_HANDLE_INVALID"),
       "closing it twice is refused by name");

    /* (8) */
    ok(logged("C_GetInfo") && logged("C_GetSlotInfo") && logged("C_GetSessionInfo")
       && logged("C_SetPIN") && logged("C_Logout") && logged("C_CloseAllSessions")
       && logged("C_InitPIN") && logged("C_GetMechanismInfo"),
       "the call log names every new call");
    ok(log_has("CKM_AES_GCM"), "  and names mechanisms by their standard name");
    ok(!log_has(SO_PIN) && !log_has(USER_PIN) && !log_has(USER_PIN2) && !log_has(USER_PIN3),
       "no PIN in any record");

    pkiops_unload();
    printf("\n%s: %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return fails ? 1 : 0;
}
