/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Afchine Madjlessi
 *
 * The DRBG health tests fire where SP 800-90B says, and not before.
 *
 * Until this test the RCT and the APT had only ever been seen passing: a DRBG
 * cannot be asked for a biased stream, and nothing fed them one. The APT
 * cutoff was 51, attributed to an SP 800-90B table that gives no such value;
 * the formula of §4.4.2, C = 1 + CRITBINOM(W, 2^-H, 1 - alpha), gives 19 for
 * W = 512, H = 8, alpha = 2^-40 (docs/RNG.md §3).
 *
 * Each case runs in its own child, because the tests keep state across calls
 * and an alarm latches the module into the error state for good. A child
 * exits 0 when the check passed, 1 when it raised the alarm AND the module is
 * latched, 2 for anything else.
 *
 * Both sides of each cutoff: one sample short of it passes, the cutoff
 * fails. Plus a window boundary (the APT count restarts every 512 bytes), a
 * repeated 16-byte block (CRNGT), and 4 MiB of real DRBG output, which must
 * not raise a false alarm.
 *
 * Linked against the objects: fhsm_drbg_health_check is not exported.
 */
#include "fhsm_common.h"
#include "fhsm_drbg.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <openssl/rand.h>

#define W 512

static int g_fail = 0;
static void ok(int cond, const char *what) {
    printf("  %-62s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) g_fail++;
}

static int verdict(fhsm_rv_t rv) {
    if (rv == FHSM_RV_OK) return 0;
    if (rv == FHSM_RV_RNG_FAILURE && fhsm_state_get() == FHSM_STATE_ERROR)
        return 1;
    return 2;
}

/* Run up to two buffers through the health tests in a fresh child. */
static int run(const uint8_t *a, size_t na, const uint8_t *b, size_t nb) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        fhsm_rv_t rv = fhsm_drbg_health_check(a, na);
        if (rv == FHSM_RV_OK && b) rv = fhsm_drbg_health_check(b, nb);
        _exit(verdict(rv));
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 3;
}

/* A byte stream with no run longer than one and no repeated value at the
 * start of a window, except where a case puts one. */
static void filler(uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; ++i) buf[i] = (uint8_t)(1 + (i % 255));
}

/* `count` occurrences of the value 0, the first at the start of the window
 * that begins at `start`, spread so that no two are adjacent. */
static void plant(uint8_t *buf, size_t start, int count) {
    for (int k = 0; k < count; ++k) buf[start + (size_t)k * 27] = 0;
}

int main(void)
{
    static uint8_t buf[4 * W];

    printf("DRBG health tests: RCT C=6, APT W=512 C=19 (SP 800-90B, H=8, 2^-40)\n\n");

    /* RCT. */
    filler(buf, 64);
    memset(buf, 0x5a, 5);
    ok(run(buf, 64, NULL, 0) == 0, "RCT: 5 identical bytes in a row pass");
    memset(buf, 0x5a, 6);
    ok(run(buf, 64, NULL, 0) == 1, "RCT: 6 identical bytes in a row raise the alarm");

    /* APT, within one window. */
    filler(buf, W);
    plant(buf, 0, 18);
    ok(run(buf, W, NULL, 0) == 0, "APT: the first value 18 times in a window passes");
    filler(buf, W);
    plant(buf, 0, 19);
    ok(run(buf, W, NULL, 0) == 1, "APT: 19 times raises the alarm");
    filler(buf, W);
    plant(buf, 0, 52);
    ok(run(buf, W, NULL, 0) == 1, "APT: 52 times, the old threshold, raises it too");

    /* APT, across a window boundary: the count restarts. */
    filler(buf, 2 * W);
    plant(buf, 0, 18);
    plant(buf, W, 18);
    ok(run(buf, 2 * W, NULL, 0) == 0, "APT: 18 in each of two windows passes");

    /* The same across two calls: state carries over. */
    filler(buf, W);
    plant(buf, 0, 19);
    ok(run(buf, 300, buf + 300, W - 300) == 1,
       "APT: 19 in a window split over two calls raises the alarm");

    /* CRNGT. */
    {
        uint8_t blk[32];
        filler(blk, sizeof blk);
        ok(run(blk, sizeof blk, blk, sizeof blk) == 1,
           "CRNGT: the same first 16 bytes twice raises the alarm");
        uint8_t blk2[32];
        filler(blk2, sizeof blk2);
        blk2[15] ^= 0x80;
        ok(run(blk, sizeof blk, blk2, sizeof blk2) == 0,
           "CRNGT: a different block passes");
    }

    /* Real output: 4 MiB in 64 KiB calls, as fhsm_drbg_bytes would. */
    {
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            static uint8_t chunk[65536];
            for (int i = 0; i < 64; ++i) {
                if (RAND_bytes(chunk, (int)sizeof chunk) != 1) _exit(2);
                fhsm_rv_t rv = fhsm_drbg_health_check(chunk, sizeof chunk);
                if (rv != FHSM_RV_OK) _exit(verdict(rv));
            }
            _exit(0);
        }
        int st = 0;
        waitpid(pid, &st, 0);
        ok(WIFEXITED(st) && WEXITSTATUS(st) == 0,
           "4 MiB of DRBG output: no false alarm");
    }

    printf("\n%s\n", g_fail ? "FAIL" : "PASS");
    return g_fail ? 1 : 0;
}
