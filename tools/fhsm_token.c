/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * fhsm-token --- provision a token: initialise it, set the user PIN, and say
 *                what state a slot is in.
 *
 *  Usage :
 *    fhsm-token init [--label TEXT] [--slot N] [--module PATH]
 *    fhsm-token info [--slot N] [--module PATH]
 *
 *  Why this exists. docs/FHSM_CSR.md told operators hitting CKR_TOKEN_NOT_PRESENT
 *  to "initialise it first (C_InitToken, or the module's own provisioning
 *  tool)". There was no such tool. Every path into this project's own tooling
 *  therefore started at a step that could not be taken -- the tests reach
 *  C_InitToken directly from C, which is why it went unnoticed for so long.
 *
 *  Separate from fhsm-csr on the reasoning already settled when fhsm-ca was
 *  split out: a binary named for certification requests should not also be the
 *  thing that wipes and provisions a token. These are different operations,
 *  performed by different people, and one of them destroys data.
 *
 *  Both PINs come from the environment -- FHSM_SO_PIN and FHSM_PIN -- never
 *  from an argument. Same rule as the other tools, and it matters more here
 *  than anywhere else: `init` is the one command that takes the Security
 *  Officer PIN, which is the credential that can re-initialise the token and
 *  reset the user PIN.
 *
 *  The work is in tools/pkiops.c, which the planned graphical interface calls
 *  too (docs/fhsm-gui-plan.md). What stays here is the command line: the
 *  arguments, the environment, and every message that names them.
 * ========================================================================= */
#include "pkiops.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *prog = "fhsm-token";

/* What a refused operation does at the command line. */
static void fail(const struct p11_err *e) {
    fprintf(stderr, "%s: %s", prog, e->msg);
    exit(e->code);
}

static void usage(void) {
    fprintf(stderr,
      "fhsm-token --- provision a token\n\n"
      "  fhsm-token init [--label TEXT] [--slot N] [--module PATH] [--force]\n"
      "  fhsm-token info [--slot N] [--module PATH]\n\n"
      "  --label TEXT    token label, at most 32 characters (default \"freehsm\")\n"
      "  --slot N        slot to address. Default: the lowest empty slot for\n"
      "                  init, the one initialised token for info.\n"
      "  --module PATH   PKCS#11 module (default ./libfreehsm.so)\n"
      "  --force         init: re-initialise a token that already is one\n\n"
      "  init reads the Security Officer PIN from FHSM_SO_PIN and the user PIN\n"
      "  from FHSM_PIN. Neither can be passed as an argument: arguments are\n"
      "  visible in ps to every user on the machine.\n\n"
      "  WARNING: init on an already-initialised token DESTROYS every key it\n"
      "  holds. That is what C_InitToken means, and this tool refuses to run\n"
      "  it unless --force is given.\n\n"
      "  Exit codes: 0 success. 1 usage, or a PIN not set in the environment.\n"
      "  2 module or PKCS#11 failure. 5 the token is already initialised and\n"
      "  --force was not given.\n");
    exit(1);
}

static int cmd_info(const char *module, long slot) {
    struct p11_err e;
    pkiops_handle sid = 0;
    if (pkiops_open(module, slot, PKIOPS_SLOT_ANY, &sid, &e)) fail(&e);
    struct pkiops_token_info ti;
    if (pkiops_token_info(sid, &ti, &e)) fail(&e);

    /* The module's own description first: FreeHSM says there whether it runs
     * unsigned or with its audit log off, and an operator checking a token
     * should not need pkcs11-tool to see it. C_GetInfo is optional to the
     * loader; a module without it prints no line. */
    struct pkiops_module_info mi;
    struct p11_err me;
    if (pkiops_module_info(&mi, &me) == 0)
        printf("module %s\n", mi.description);
    printf("slot %lu\n", (unsigned long)sid);
    printf("  %-14s %s\n", "label",        ti.label);
    printf("  %-14s %s\n", "manufacturer", ti.manufacturer);
    printf("  %-14s %s\n", "model",        ti.model);
    printf("  %-14s %s\n", "serial",       ti.serial);
    printf("  %-14s %s\n", "initialised",
           ti.initialised ? "yes" : "no  -- run `fhsm-token init`");
    printf("  %-14s %s\n", "user PIN", ti.user_pin_set ? "set" : "not set");
    if (ti.so_pin_locked)   printf("  %-14s %s\n", "warning", "SO PIN is LOCKED");
    if (ti.user_pin_locked) printf("  %-14s %s\n", "warning", "user PIN is LOCKED");
    printf("  %-14s %lu..%lu\n", "PIN length", ti.min_pin, ti.max_pin);

    pkiops_close();
    return 0;
}

static int cmd_init(const char *module, long slot, const char *label, int force) {
    struct p11_err e;
    pkiops_handle sid = 0;
    const char *so   = getenv("FHSM_SO_PIN");
    const char *user = getenv("FHSM_PIN");
    if (!so || !*so) {
        fprintf(stderr, "fhsm-token: FHSM_SO_PIN is not set.\n"
                        "  The Security Officer PIN initialises the token and can reset the\n"
                        "  user PIN. It is read from the environment, never from an argument.\n");
        return 1;
    }
    if (!user || !*user) {
        fprintf(stderr, "fhsm-token: FHSM_PIN is not set.\n"
                        "  init sets the user PIN as well, so both are needed. Setting only\n"
                        "  the SO PIN would leave a token no application can log into.\n");
        return 1;
    }
    /* Resolved once, before anything is written. A slot the operator did not
     * choose is the one mistake here that cannot be undone. */
    if (pkiops_open(module, slot, PKIOPS_SLOT_FOR_INIT, &sid, &e)) fail(&e);

    /* Check the length here as well, against the bounds the module itself
     * advertises rather than a copy of them. The module refuses out-of-range
     * PINs with CKR_PIN_LEN_RANGE, but a numeric code at the end of a command
     * is not an explanation -- and the first thing an operator does with a
     * placeholder PIN from a manual is paste it. */
    struct pkiops_token_info ti;
    {
        unsigned long lo = 4, hi = 64;
        if (pkiops_token_info(sid, &ti, &e) == 0 && ti.min_pin && ti.min_pin <= ti.max_pin) {
            lo = ti.min_pin;
            hi = ti.max_pin;
        }
        int bad_so   = strlen(so)   < lo || strlen(so)   > hi;
        int bad_user = strlen(user) < lo || strlen(user) > hi;
        const char *which = bad_so && bad_user ? "FHSM_SO_PIN and FHSM_PIN are"
                          : bad_so             ? "FHSM_SO_PIN is"
                          : bad_user           ? "FHSM_PIN is" : NULL;
        if (which) {
            fprintf(stderr, "fhsm-token: %s outside the token's accepted length "
                            "(%lu..%lu characters).\n"
                            "  Nothing was changed. If you pasted a placeholder from a\n"
                            "  manual, that is the usual cause.\n", which, lo, hi);
            pkiops_close();
            return 1;
        }
    }

    if (strlen(label) > 32) {
        fprintf(stderr, "fhsm-token: --label is at most 32 characters "
                        "(PKCS#11 pads it to exactly that).\n");
        pkiops_close();
        return 1;
    }

    /* Refuse to wipe a live token by accident. C_InitToken destroys every
     * object, and an operator who typed `init` meaning `info` should not lose
     * a CA key to a four-character difference. */
    if (!force && pkiops_token_info(sid, &ti, &e) == 0 && ti.initialised) {
        fprintf(stderr,
          "fhsm-token: slot %lu already holds an initialised token (\"%s\").\n"
          "  Re-initialising DESTROYS every key on it. If that is what you\n"
          "  want, pass --force. If you meant to look, use `fhsm-token info`.\n",
          (unsigned long)sid, ti.label);
        pkiops_close();
        return 5;
    }

    if (pkiops_token_init(sid, (const uint8_t *)so, strlen(so),
                          (const uint8_t *)user, strlen(user), label, &e))
        fail(&e);

    pkiops_close();
    fprintf(stderr, "fhsm-token: slot %lu initialised as \"%s\", user PIN set.\n"
                    "  Next: fhsm-csr keygen --label NAME\n",
            (unsigned long)sid, label);
    return 0;
}

int main(int argc, char **argv) {
    struct p11_err e;
    if (argc < 2) usage();
    const char *module = "./libfreehsm.so", *label = "freehsm";
    int force = 0; long slot = -1;
    for (int i = 2; i < argc; ++i) {
        if      (!strcmp(argv[i],"--module") && i+1<argc) module = argv[++i];
        else if (!strcmp(argv[i],"--label")  && i+1<argc) label  = argv[++i];
        else if (!strcmp(argv[i],"--slot")   && i+1<argc) {
            if (pkiops_parse_slot(argv[++i], &slot, &e)) fail(&e);
        }
        else if (!strcmp(argv[i],"--force")) force = 1;
        else if (!strncmp(argv[i],"--pin",5) || !strncmp(argv[i],"--so-pin",8)) {
            fprintf(stderr, "fhsm-token: PINs are not accepted as arguments. Set\n"
                            "  FHSM_SO_PIN and FHSM_PIN instead: an argument is visible in\n"
                            "  ps to every user on this machine.\n");
            return 1;
        }
        else usage();
    }
    if (!strcmp(argv[1], "init")) return cmd_init(module, slot, label, force);
    if (!strcmp(argv[1], "info")) return cmd_info(module, slot);
    usage();
    return 1;
}
