/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Simorgh Labs
 *
 * A failed fsync must stop the module, like a failed write does.
 *
 * `fhsm_audit_event` checked `write()` and latched ERROR when it failed, then
 * called `fsync()` and threw the answer away. On most filesystems a deferred
 * write error is reported at fsync and nowhere else — so the control that
 * exists to stop the module when the log cannot be written was wired to the
 * call that usually succeeds, and not to the call that usually reports.
 *
 * The same shape as #61, #49 and the ulPinLen defect: a rule applied to some
 * of the paths that reach a state and not the rest. Both fsyncs in the
 * key-provisioning code check their return; the one in the hot path did not.
 *
 * Staging a failing fsync. This test used to point the log at a FIFO, where
 * `write` succeeds and `fsync` returns EINVAL. That was also what any
 * operator naming a FIFO or /dev/null got: the module latched ERROR at the
 * first event, inside C_Initialize, right after announcing that lines would
 * be written and nothing made durable. A stream now gets no barrier, so the
 * failure is staged with fhsm_audit_test_fail_next_sync(), compiled in only
 * for this test's build (-DFHSM_AUDIT_TEST_HOOKS), on a regular log.
 *
 * Both halves are checked: a stream takes no barrier and does not stop the
 * module; a failed barrier on a log does.
 *
 * The FIFO's reader matters: opening a FIFO for writing blocks until someone
 * opens it for reading, so the thread is started first and drains until EOF.
 */
/* Declares fhsm_audit_test_fail_next_sync(); the Makefile links this test
 * against the fhsm_audit.o built with the same macro. */
#define FHSM_AUDIT_TEST_HOOKS 1
#include "fhsm_common.h"
#include "fhsm_audit.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>

static int g_fail = 0;
static void ok(int cond, const char *what) {
    printf("  %-62s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) g_fail++;
}

static char g_fifo[512];

static void *drain(void *v) {
    (void)v;
    int fd = open(g_fifo, O_RDONLY);
    if (fd < 0) return NULL;
    char b[256];
    while (read(fd, b, sizeof b) > 0) { }
    close(fd);
    return NULL;
}

int main(void)
{
    const char *dir = getenv("FHSM_TOKENS_DIR");
    if (!dir || !*dir) dir = "/tmp";
    snprintf(g_fifo, sizeof g_fifo, "%s/audit.fifo", dir);
    unlink(g_fifo);

    printf("A failed fsync stops the module; a stream takes none\n\n");

    uint8_t key[32];
    memset(key, 0x42, sizeof key);
    uint64_t ev0 = 0, ba0 = 0, ev1 = 0, ba1 = 0;

    /* 1. A stream: lines written, no barrier, the module goes on. */
    if (mkfifo(g_fifo, 0600) != 0) {
        printf("  cannot create a FIFO at %s -- stream half skipped\n", g_fifo);
    } else {
        pthread_t reader;
        if (pthread_create(&reader, NULL, drain, NULL) != 0) {
            printf("  cannot start the reader -- stream half skipped\n");
        } else {
            /* Opening blocks until the reader arrives. */
            fhsm_rv_t rv = fhsm_audit_open(g_fifo, FHSM_SLICE(key, 32));
            ok(rv == FHSM_RV_OK, "the log opens on a FIFO");
            fhsm_audit_barrier_stats(&ev0, &ba0);
            rv = fhsm_audit_event(FHSM_EV_LOGIN_FAIL, -1, -1, FHSM_ROLE_USER,
                                   FHSM_RV_PIN_INCORRECT, "actor", "CN=stream", NULL);
            fhsm_audit_barrier_stats(&ev1, &ba1);
            ok(rv == FHSM_RV_OK, "an event on a stream succeeds");
            ok(ev1 == ev0 + 1 && ba1 == ba0, "  it is written, and no barrier is taken");
            ok(fhsm_state_get() != FHSM_STATE_ERROR, "  and the module is not in ERROR");
            fhsm_audit_close();
            pthread_join(reader, NULL);
        }
        unlink(g_fifo);
    }

    /* 2. A log whose barrier fails: the event fails and the module stops. */
    char base[512];
    snprintf(base, sizeof base, "%s/fsync.log", dir);
    fhsm_rv_t rv = fhsm_audit_open(base, FHSM_SLICE(key, 32));
    ok(rv == FHSM_RV_OK, "the log opens on a regular file");
    rv = fhsm_audit_event(FHSM_EV_LOGIN_FAIL, -1, -1, FHSM_ROLE_USER,
                           FHSM_RV_PIN_INCORRECT, "actor", "CN=fsync", NULL);
    ok(rv == FHSM_RV_OK && fhsm_state_get() != FHSM_STATE_ERROR,
       "control: an event whose barrier succeeds");
    fhsm_audit_test_fail_next_sync();
    rv = fhsm_audit_event(FHSM_EV_LOGIN_FAIL, -1, -1, FHSM_ROLE_USER,
                           FHSM_RV_PIN_INCORRECT, "actor", "CN=fsync", NULL);
    ok(rv != FHSM_RV_OK, "an event whose barrier fails reports failure");
    ok(fhsm_state_get() == FHSM_STATE_ERROR, "  and the module has latched ERROR");
    char actual[600] = {0};
    fhsm_audit_current_path(actual, sizeof actual);
    fhsm_audit_close();
    if (actual[0]) unlink(actual);

    printf("\n%s : %d failure(s)\n", g_fail ? "FAIL" : "PASS", g_fail);
    return g_fail ? 1 : 0;
}
