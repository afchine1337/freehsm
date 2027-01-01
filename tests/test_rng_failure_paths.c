/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Afchine Madjlessi
 *
 * A failed random draw ends the operation; it is never used.
 *
 * Sixteen calls to fhsm_rng_bytes ignored its result. Once the module is in
 * its error state the RNG writes nothing, so the buffer kept what it held:
 * C_InitToken wrote a token whose DEK was all zeros under a zero nonce and a
 * zero salt; a store write reused a stale GCM nonce under the DEK; and
 * creating a token object before a login looped for ever, its tag never
 * leaving zero, with the token's lock held.
 *
 * Each case runs in its own child, since the error state is permanent. The
 * child sets the module up, latches the error state the way an RNG alarm
 * does, and calls the token function directly: through C_* the call would be
 * refused at the door, before it reached the draw. What is checked: the call
 * fails, the token file is what it was (or was never created), and nothing
 * hangs (a 20 s alarm). Two controls, without the latch, show the same calls
 * succeed, so the failures are the RNG's and not the setup's.
 *
 * Linked against the objects: the token API is not exported.
 */
#include "fhsm_common.h"
#include "fhsm_token.h"

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

unsigned long C_Initialize(void *pInitArgs);

#define SO_PIN   "so-pin-1234"
#define USER_PIN "user-pin-5678"
#define CKO_DATA_       0u
#define CKO_PUBLIC_KEY_ 2u
#define CKK_EC_         3u

static int g_fail = 0;
static void ok(int cond, const char *what) {
    printf("  %-64s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) g_fail++;
}

/* The whole file, or NULL with *len 0 when there is none. */
static uint8_t *slurp(const char *path, size_t *len) {
    *len = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); return NULL; }
    uint8_t *b = malloc((size_t)st.st_size + 1);
    ssize_t r = b ? read(fd, b, (size_t)st.st_size) : -1;
    close(fd);
    if (r != st.st_size) { free(b); return NULL; }
    *len = (size_t)r;
    return b;
}

static int same_file(const char *path, const uint8_t *before, size_t blen) {
    size_t alen;
    uint8_t *after = slurp(path, &alen);
    int same = after && alen == blen && memcmp(after, before, blen) == 0;
    free(after);
    return same;
}

/* Child exit codes: 0 as expected, 1 not as expected, 2 setup failed. */
enum { C_INIT, C_REINIT, C_INIT_USER_PIN, C_SET_PIN, C_OBJECT_ADD, C_STORE_WRITE,
       C_PENDING, CTRL_INIT, CTRL_PENDING };

static int child(int which, const char *dir) {
    alarm(20);
    if (C_Initialize(NULL) != 0) return 2;
    char path[512];
    snprintf(path, sizeof path, "%s/case%d.tok", dir, which);

    fhsm_token_t *t = NULL;
    uint8_t *before = NULL;
    size_t blen = 0;
    uint32_t h = 0;
    const uint8_t val[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };

    switch (which) {
    case CTRL_INIT:
        return fhsm_token_init(path, SO_PIN, "ctrl", &t) == FHSM_RV_OK
            && access(path, F_OK) == 0 ? 0 : 1;

    case C_INIT:
        fhsm_state_latch_error("test: RNG failure");
        return fhsm_token_init(path, SO_PIN, "t", &t) != FHSM_RV_OK
            && t == NULL && access(path, F_OK) != 0 ? 0 : 1;

    case C_REINIT:
    case C_INIT_USER_PIN:
    case C_SET_PIN:
    case C_OBJECT_ADD:
    case C_STORE_WRITE:
        if (fhsm_token_init(path, SO_PIN, "t", &t) != FHSM_RV_OK) return 2;
        if (which == C_INIT_USER_PIN
            && fhsm_token_login(t, FHSM_ROLE_SO, SO_PIN, strlen(SO_PIN)) != FHSM_RV_OK)
            return 2;
        /* A change to an object that exists draws only the blob's nonce. */
        if (which == C_STORE_WRITE
            && fhsm_token_object_add(t, CKO_DATA_, 0, "d", val, sizeof val,
                                     NULL, 0, 0, &h) != FHSM_RV_OK)
            return 2;
        before = slurp(path, &blen);
        if (!before) return 2;
        fhsm_state_latch_error("test: RNG failure");
        {
            fhsm_rv_t rv;
            if (which == C_REINIT)
                rv = fhsm_token_reinit(t, "new-so-pin-99", "t2");
            else if (which == C_INIT_USER_PIN)
                rv = fhsm_token_init_user_pin(t, USER_PIN);
            else if (which == C_SET_PIN)
                rv = fhsm_token_set_pin(t, FHSM_ROLE_SO, SO_PIN, "new-so-pin-99");
            else if (which == C_STORE_WRITE)
                rv = fhsm_token_object_set_flags2(t, h, FHSM_OBJF2_NOT_COPYABLE);
            else
                rv = fhsm_token_object_add(t, CKO_DATA_, 0, "d", val, sizeof val,
                                           NULL, 0, 0, &h);
            return rv != FHSM_RV_OK && same_file(path, before, blen) ? 0 : 1;
        }

    case C_PENDING:
    case CTRL_PENDING:
        /* A token object made before any login is pending: it takes a tag. */
        if (fhsm_token_init(path, SO_PIN, "t", &t) != FHSM_RV_OK) return 2;
        fhsm_token_close(t);
        t = NULL;
        if (fhsm_token_load(path, &t) != FHSM_RV_OK) return 2;
        if (which == CTRL_PENDING)
            return fhsm_token_object_add(t, CKO_PUBLIC_KEY_, CKK_EC_, "pub",
                                         val, sizeof val, NULL, 0, 0, &h)
                   == FHSM_RV_OK ? 0 : 1;
        before = slurp(path, &blen);
        if (!before) return 2;
        fhsm_state_latch_error("test: RNG failure");
        return fhsm_token_object_add(t, CKO_PUBLIC_KEY_, CKK_EC_, "pub",
                                     val, sizeof val, NULL, 0, 0, &h) != FHSM_RV_OK
            && same_file(path, before, blen) ? 0 : 1;
    }
    return 2;
}

static void run(int which, const char *dir, const char *what) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) _exit(child(which, dir));
    int st = 0;
    waitpid(pid, &st, 0);
    if (WIFSIGNALED(st)) {
        char m[160];
        snprintf(m, sizeof m, "%s (killed by signal %d%s)", what, WTERMSIG(st),
                 WTERMSIG(st) == SIGALRM ? ": hung" : "");
        ok(0, m);
        return;
    }
    if (WIFEXITED(st) && WEXITSTATUS(st) == 2) {
        char m[160];
        snprintf(m, sizeof m, "%s (setup failed)", what);
        ok(0, m);
        return;
    }
    ok(WIFEXITED(st) && WEXITSTATUS(st) == 0, what);
}

int main(void)
{
    char dir[] = "/tmp/fhsm-rngfail-XXXXXX";
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }

    printf("A failed RNG draw ends the operation (module latched before each)\n\n");

    run(CTRL_INIT,       dir, "control: a token is created without the latch");
    run(CTRL_PENDING,    dir, "control: an object is made before login without the latch");
    run(C_INIT,          dir, "C_InitToken, new token: refused, no file written");
    run(C_REINIT,        dir, "C_InitToken, existing token: refused, file unchanged");
    run(C_INIT_USER_PIN, dir, "C_InitPIN: refused, file unchanged");
    run(C_SET_PIN,       dir, "C_SetPIN: refused, file unchanged");
    run(C_OBJECT_ADD,    dir, "a new object (its tag): refused, file unchanged");
    run(C_STORE_WRITE,   dir, "store write (blob nonce): refused, file unchanged");
    run(C_PENDING,       dir, "object before login (pending tag): refused, no hang");

    printf("\n%s\n", g_fail ? "FAIL" : "PASS");
    return g_fail ? 1 : 0;
}
