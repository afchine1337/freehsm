/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_p11_names.c --- the names table against the module's own numbers
 * (docs/fhsm-gui-expert-plan.md, stage 1).
 *
 *  tools/p11_names.c carries a second copy of the mechanism numbers, and a
 *  second copy of an ordering or a numbering is safe only while something
 *  compares them (#61). So:
 *
 *   (1) every `#define CKM_x 0x...` in include/fhsm_pkcs11_mechanisms.h, the
 *       header scripts/gen_p11_thunks.py generates, has the same number and
 *       the same name in p11_ckm_name -- read from the file, so a mechanism
 *       added to the generator and not here fails the build's tests
 *   (2) no name appears twice in the CKM or CKA tables, and each parses back
 *       to its own number, with and without the prefix
 *   (3) the flags text names known bits and prints the rest as a number
 * ========================================================================= */
#include "p11_names.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

int main(int argc, char **argv) {
    const char *hdr = argc > 1 ? argv[1] : "include/fhsm_pkcs11_mechanisms.h";
    printf("PKCS#11 names\n\n");

    /* (1) */
    FILE *f = fopen(hdr, "r");
    if (!f) { fprintf(stderr, "cannot open %s\n", hdr); return 2; }
    char line[512];
    int seen = 0, wrong = 0;
    while (fgets(line, sizeof line, f)) {
        char name[128]; unsigned long v = 0;
        if (sscanf(line, " #define %127s 0x%lx", name, &v) != 2) continue;
        if (strncmp(name, "CKM_", 4) != 0) continue;
        seen++;
        const char *got = p11_ckm_name(v);
        if (!got || strcmp(got, name) != 0) {
            printf("    %s 0x%lx: table says %s\n", name, v, got ? got : "nothing");
            wrong++;
        }
    }
    fclose(f);
    printf("    %d mechanisms in %s\n", seen, hdr);
    ok(seen > 200, "the generated header was read");
    ok(wrong == 0, "every generated CKM_* has its number and name in the table");

    /* (2) */
    int dup = 0, back = 0;
    unsigned long v, w;
    const char *n, *m;
    for (size_t i = 0; (n = p11_ckm_at(i, &v)) != NULL; i++) {
        for (size_t j = i + 1; (m = p11_ckm_at(j, &w)) != NULL; j++)
            if (!strcmp(n, m) || v == w) dup++;
        unsigned long p = ~0UL, q = ~0UL;
        if (p11_ckm_parse(n, &p) || p != v || p11_ckm_parse(n + 4, &q) || q != v) back++;
    }
    ok(dup == 0, "no mechanism name or number appears twice");
    ok(back == 0, "every mechanism name parses back, with and without CKM_");
    dup = 0; back = 0;
    for (size_t i = 0; (n = p11_cka_at(i, &v)) != NULL; i++) {
        for (size_t j = i + 1; (m = p11_cka_at(j, &w)) != NULL; j++)
            if (!strcmp(n, m) || v == w) dup++;
        unsigned long p = ~0UL, q = ~0UL;
        if (p11_cka_parse(n, &p) || p != v || p11_cka_parse(n + 4, &q) || q != v) back++;
    }
    ok(dup == 0, "no attribute name or number appears twice");
    ok(back == 0, "every attribute name parses back, with and without CKA_");
    unsigned long x = 7;
    ok(p11_cka_parse("CKA_NO_SUCH_THING", &x) == -1 && x == 7,
       "an unknown name is refused and leaves the output alone");
    ok(!strcmp(p11_ckr_name(0xA0UL), "CKR_PIN_INCORRECT") && p11_ckr_name(0x80000004UL) == NULL,
       "return values: standard by name, vendor left to the caller");

    /* (3) */
    char buf[256];
    ok(!strcmp(p11_flags_text(P11_FLAGS_TOKEN, 0x405UL, buf, sizeof buf),
               "CKF_RNG | CKF_LOGIN_REQUIRED | CKF_TOKEN_INITIALIZED"),
       "token flags by name");
    ok(!strcmp(p11_flags_text(P11_FLAGS_SESSION, 0x6UL | 0x100UL, buf, sizeof buf),
               "CKF_RW_SESSION | CKF_SERIAL_SESSION | 0x100"),
       "an unknown bit is shown as a number");
    ok(!strcmp(p11_flags_text(P11_FLAGS_MECHANISM, 0, buf, sizeof buf), "none"),
       "no flags is \"none\"");
    char tiny[8];
    p11_flags_text(P11_FLAGS_TOKEN, 0x405UL, tiny, sizeof tiny);
    ok(strlen(tiny) < sizeof tiny, "a short buffer is cut, not overrun");

    printf("\n%s: %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return fails ? 1 : 0;
}
