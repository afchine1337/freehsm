/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Afchine Madjlessi
 *
 * The module at process exit: finalized before OpenSSL goes, and silent
 * after its own OpenSSL context is released.
 *
 * With OpenSSL 4, libcrypto cleans up in a library destructor, which runs
 * after the module's own and frees the providers loaded into its default
 * context. pkcs11-provider's teardown then closed its sessions and called
 * C_Finalize: the last C_CloseSession logged the user out and C_Finalize
 * recorded the finalization, two audit HMACs fetched from the half-freed
 * context. pkcs11-provider's pem_encoder and uri tests, against OpenSSL
 * 4.1.1, died with SIGSEGV after doing their work.
 *
 * Three things are checked:
 *
 *   1. a process that exits without C_Finalize is finalized by the module
 *      itself, at exit, with a module_finalize line closing its audit log;
 *   2. a forked child of an initialized process that exits writes nothing to
 *      the parent's log -- the chain is the parent's;
 *   3. a C_Finalize that arrives after the module's context was released, as
 *      when the exit handler could not run, succeeds and writes nothing --
 *      the audit counter is how "made no OpenSSL call" is observed. A control
 *      cycle first shows the counter moving when C_Finalize does write.
 *
 * Linked against the objects, not the shared library: fhsm_libctx_release,
 * fhsm_audit_barrier_stats and fhsm_audit_current_path are not exported.
 */
#include "fhsm_common.h"
#include "fhsm_apilock.h"
#include "fhsm_audit.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

unsigned long C_Initialize(void *pInitArgs);
unsigned long C_Finalize(void *pReserved);

static int g_fail = 0;
static void ok(int cond, const char *what) {
    printf("  %-60s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) g_fail++;
}

static uint64_t events(void) {
    uint64_t n = 0;
    fhsm_audit_barrier_stats(&n, NULL);
    return n;
}

/* The last non-empty line of a file, or "" if it cannot be read. */
static void last_line(const char *path, char *out, size_t cap) {
    char line[4096];
    out[0] = '\0';
    FILE *f = fopen(path, "r");
    if (!f) return;
    while (fgets(line, sizeof line, f))
        if (line[0] != '\n') snprintf(out, cap, "%s", line);
    fclose(f);
}

int main(void)
{
    char path[600], last[4096];

    printf("The module at process exit\n\n");
    fflush(stdout);

    /* 1. A child that initializes and exits without C_Finalize. */
    {
        int fd[2];
        if (pipe(fd) != 0) { perror("pipe"); return 1; }
        pid_t pid = fork();
        if (pid == 0) {
            close(fd[0]);
            if (C_Initialize(NULL) != 0) _exit(2);
            char p[600] = {0};
            fhsm_audit_current_path(p, sizeof p);
            if (write(fd[1], p, sizeof p) != (ssize_t)sizeof p) _exit(3);
            close(fd[1]);
            exit(0);                 /* exit, not _exit: the handlers run */
        }
        close(fd[1]);
        memset(path, 0, sizeof path);
        ssize_t n = read(fd[0], path, sizeof path);
        close(fd[0]);
        int st = 0;
        waitpid(pid, &st, 0);
        ok(n == (ssize_t)sizeof path && WIFEXITED(st) && WEXITSTATUS(st) == 0,
           "a process initializes and exits without C_Finalize");
        last_line(path, last, sizeof last);
        ok(strstr(last, "module_finalize") != NULL,
           "and its audit log ends with module_finalize");
    }

    /* 2. A forked child of an initialized process exits. */
    {
        ok(C_Initialize(NULL) == 0, "C_Initialize");
        fhsm_audit_current_path(path, sizeof path);
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) exit(0);
        int st = 0;
        waitpid(pid, &st, 0);
        last_line(path, last, sizeof last);
        ok(WIFEXITED(st) && strstr(last, "module_finalize") == NULL,
           "a forked child's exit writes nothing to the parent's log");
        uint64_t before = events();
        ok(C_Finalize(NULL) == 0, "C_Finalize");
        ok(events() > before, "an ordinary C_Finalize writes to the audit log");
    }

    /* 3. C_Finalize after the module's context was released. */
    {
        ok(C_Initialize(NULL) == 0, "C_Initialize again");
        fhsm_libctx_release();
        ok(fhsm_libctx_released(), "the context is released, as by the destructor");
        uint64_t before = events();
        ok(C_Finalize(NULL) == 0, "C_Finalize after the release");
        ok(events() == before, "and it writes nothing: no OpenSSL call");
        ok(C_Finalize(NULL) != 0, "a second C_Finalize is refused as before");
    }

    printf("\n%s\n", g_fail ? "FAIL" : "PASS");
    return g_fail ? 1 : 0;
}
