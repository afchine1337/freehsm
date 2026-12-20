/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_hss_backends.c --- the two HSS verifiers of src/fhsm_hss.c agree.
 *
 * The module verifies HSS with OpenSSL's LMS where the provider has it
 * (OpenSSL 3.6+, built with enable-lms), and with its own code where not.
 * Each vector of tests/vectors/hss_kat.txt goes to both:
 *
 *   (1) the own verifier gives the vector's verdict, always
 *   (2) where OpenSSL has LMS, it gives the same verdict, and so does the
 *       automatic choice; where it has not, asking for it is
 *       FHSM_RV_MECHANISM_INVALID and the automatic choice is the own code
 *   (3) fhsm_hss_pub_parse reads RFC 8554 test case 1's key as L = 2,
 *       LMS type 5, LM-OTS type 4, and refuses it one byte short
 *
 * Run with OPENSSL_CONF=/dev/null: the default provider, so (2) runs only
 * against an OpenSSL built with enable-lms, which CI's OpenSSL 4 job is.
 * ======================================================================== */
#include "fhsm_hss.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define KAT_FILE "tests/vectors/hss_kat.txt"

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-70s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static uint8_t *unhex(const char *h, size_t *len) {
    if (!strcmp(h, "-")) { *len = 0; return calloc(1, 1); }
    size_t n = strlen(h);
    if (n % 2) return NULL;
    uint8_t *b = malloc(n / 2 + 1);
    if (!b) return NULL;
    for (size_t i = 0; i < n / 2; ++i) {
        unsigned v;
        if (sscanf(h + 2 * i, "%2x", &v) != 1) { free(b); return NULL; }
        b[i] = (uint8_t)v;
    }
    *len = n / 2;
    return b;
}

int main(void)
{
    FILE *f = fopen(KAT_FILE, "r");
    if (!f) { fprintf(stderr, "%s: cannot open (run from the tree's root)\n", KAT_FILE); return 2; }

    const int have = fhsm_hss_openssl_available();
    printf("HSS: the module's verifier and OpenSSL's LMS (%s)\n\n",
           have ? "OpenSSL has LMS: both compared" : "OpenSSL has no LMS: own verifier only");

    char *line = NULL; size_t cap = 0;
    char what[160];
    int n = 0, keyed = 0;
    while (getline(&line, &cap, f) > 0) {
        if (line[0] != 'V') continue;
        char *fld[8] = { 0 };
        int nf = 0;
        for (char *tok = strtok(line, " \r\n"); tok && nf < 8; tok = strtok(NULL, " \r\n"))
            fld[nf++] = tok;
        if (nf != 7) { ok(0, "a vector line with the expected fields"); continue; }
        size_t ml, pl, sl;
        uint8_t *msg = unhex(fld[2], &ml), *pk = unhex(fld[3], &pl), *sig = unhex(fld[4], &sl);
        if (!msg || !pk || !sig) {
            ok(0, "vector fields are hex");
            free(msg); free(pk); free(sig);
            continue;
        }
        n++;
        const fhsm_rv_t want = !strcmp(fld[5], "1") ? FHSM_RV_OK : FHSM_RV_SIGNATURE_INVALID;

        fhsm_rv_t own = fhsm_hss_verify(pk, pl, msg, ml, sig, sl, FHSM_HSS_BACKEND_OWN);
        snprintf(what, sizeof what, "(1) own: %s %s (rv 0x%x)", fld[1], fld[6], (unsigned)own);
        ok(own == want, what);

        fhsm_rv_t ossl = fhsm_hss_verify(pk, pl, msg, ml, sig, sl, FHSM_HSS_BACKEND_OPENSSL);
        fhsm_rv_t aut  = fhsm_hss_verify(pk, pl, msg, ml, sig, sl, FHSM_HSS_BACKEND_AUTO);
        if (have) {
            snprintf(what, sizeof what, "(2) OpenSSL: %s %s (rv 0x%x)", fld[1], fld[6], (unsigned)ossl);
            ok(ossl == want && aut == want, what);
        } else {
            snprintf(what, sizeof what, "(2) no LMS in OpenSSL: %s %s refused, own chosen",
                     fld[1], fld[6]);
            ok(ossl == FHSM_RV_MECHANISM_INVALID && aut == own, what);
        }

        if (!keyed && !strcmp(fld[1], "rfc8554-tc1")) {
            keyed = 1;
            fhsm_hss_pub_info_t hi = { 0, 0, 0 };
            ok(fhsm_hss_pub_parse(pk, pl, &hi) && hi.levels == 2 && hi.lms_type == 5
               && hi.ots_type == 4, "(3) test case 1's key: L 2, LMS type 5, LM-OTS type 4");
            ok(!fhsm_hss_pub_parse(pk, pl - 1, NULL), "(3) one byte short is refused");
        }
        free(msg); free(pk); free(sig);
    }
    free(line);
    fclose(f);
    ok(n == 73 && keyed, "the vector file had 73 vectors, test case 1 among them");

    printf("\n%s: %d failure%s\n", fails ? "FAIL" : "PASS", fails, fails == 1 ? "" : "s");
    return fails ? 1 : 0;
}
