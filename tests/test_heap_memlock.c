/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_heap_memlock.c --- the secure heap when memory is locked already (#87).
 *
 * The default heap is 8 MiB, and so is the usual RLIMIT_MEMLOCK. One page
 * locked by another library made C_Initialize answer CKR_HOST_MEMORY. The
 * module now takes half the default when secure_heap_kb is not set. A size
 * that is set is used or refused, and no heap is ever left unlocked: VmLck,
 * the kernel's own count, says what was locked.
 *
 * One process per case, since a process has one secure heap. CAP_IPC_LOCK is
 * dropped, or the limit would not apply to root. Locking goes through
 * syscall(): the sanitizers make mlock() do nothing.
 * ======================================================================== */
#include <dlfcn.h>
#include <linux/capability.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "fhsm_common.h"

#define CKR_OK_          0x0UL
#define CKR_HOST_MEMORY_ 0x2UL
#define FULL_KB ((long)(FHSM_SECURE_HEAP_BYTES / 1024))
#define HALF_KB ((long)(FHSM_SECURE_HEAP_FALLBACK_BYTES / 1024))

typedef unsigned long (*init_fn)(void *);

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-62s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static long vmlck_kb(void) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return -1;
    char line[256];
    long kb = -1;
    while (fgets(line, sizeof line, f))
        if (strncmp(line, "VmLck:", 6) == 0) { kb = strtol(line + 6, NULL, 10); break; }
    fclose(f);
    return kb;
}

static int drop_ipc_lock(void) {
    struct __user_cap_header_struct h;
    struct __user_cap_data_struct d[2];
    memset(&h, 0, sizeof h);
    memset(d, 0, sizeof d);
    h.version = _LINUX_CAPABILITY_VERSION_3;
    if (syscall(SYS_capget, &h, d) != 0) return -1;
    d[0].effective &= ~(1u << CAP_IPC_LOCK);
    return (int)syscall(SYS_capset, &h, d);
}

struct result { unsigned long rv; long locked; };

/* In a child: the limit, one page locked or not, then C_Initialize. What the
 * module writes on stderr goes to `log`. */
static int run(long limit_kb, int lock_page, const char *conf, FILE *log,
               struct result *out) {
    int p[2];
    if (ftruncate(fileno(log), 0) != 0 || pipe(p) != 0) return -1;
    rewind(log);
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        struct result r = { 0, 0 };
        static char page[4096] __attribute__((aligned(4096)));
        struct rlimit rl;
        close(p[0]);
        if (getrlimit(RLIMIT_MEMLOCK, &rl) != 0) _exit(3);
        rl.rlim_cur = (rlim_t)limit_kb * 1024;
        if (setrlimit(RLIMIT_MEMLOCK, &rl) != 0 || drop_ipc_lock() != 0) _exit(3);
        if (setenv("FHSM_CONF", conf, 1) != 0) _exit(3);
        if (lock_page && syscall(SYS_mlock, page, sizeof page) != 0) _exit(3);
        if (dup2(fileno(log), STDERR_FILENO) < 0) _exit(3);
        long before = vmlck_kb();
        void *h = dlopen("./libfreehsm.so", RTLD_NOW);
        if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); _exit(3); }
        init_fn init;
        *(void **)&init = dlsym(h, "C_Initialize");
        if (!init) _exit(3);
        r.rv = init(NULL);
        r.locked = vmlck_kb() - before;
        _exit(write(p[1], &r, sizeof r) == (ssize_t)sizeof r ? 0 : 3);
    }
    close(p[1]);
    ssize_t n = read(p[0], out, sizeof *out);
    close(p[0]);
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) return -1;
    return n == (ssize_t)sizeof *out && WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : -1;
}

static int said(FILE *log, const char *what) {
    static char buf[16384];
    rewind(log);
    size_t n = fread(buf, 1, sizeof buf - 1, log);
    buf[n] = '\0';
    return strstr(buf, what) != NULL;
}

static int write_conf(const char *path, long kb) {
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    fprintf(f, "secure_heap_kb = %ld\n", kb);
    return fclose(f);
}

int main(void) {
    char dir[] = "/tmp/fhsm-memlock-XXXXXX";
    char none[64], conf[64];
    struct result r;
    struct rlimit rl;
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 2; }
    snprintf(none, sizeof none, "%s/none.conf", dir);
    snprintf(conf, sizeof conf, "%s/freehsm.conf", dir);
    FILE *log = tmpfile();
    if (!log) { perror("tmpfile"); return 2; }

    if (getrlimit(RLIMIT_MEMLOCK, &rl) != 0) { perror("getrlimit"); return 2; }
    if (rl.rlim_max != RLIM_INFINITY && rl.rlim_max < (rlim_t)FULL_KB * 1024) {
        printf("SKIP: the hard limit on locked memory is below %ld kB\n", FULL_KB);
        fclose(log);
        rmdir(dir);
        return 0;
    }

#define RUN(limit, page, cf) \
    do { if (run((limit), (page), (cf), log, &r) != 0) { \
        ok(0, "the child ran"); said(log, ""); r.rv = ~0UL; r.locked = -1; } } while (0)

    printf("The limit is the default heap, secure_heap_kb is not set\n\n");
    RUN(FULL_KB, 0, none);
    ok(r.rv == CKR_OK_ && r.locked == FULL_KB, "nothing locked: the whole default heap");
    ok(!said(log, "NOTE : the secure heap"), "  and no note");
    RUN(FULL_KB, 1, none);
    ok(r.rv == CKR_OK_, "one page locked: C_Initialize answers CKR_OK");
    ok(r.locked == HALF_KB, "  with half the heap, locked");
    ok(said(log, "NOTE : the secure heap"), "  and says so");
    ok(said(log, "already locked 4 kB"), "  with what the process had locked");

    printf("\nThe limit holds neither size\n\n");
    RUN(HALF_KB, 1, none);
    ok(r.rv == CKR_HOST_MEMORY_ && r.locked == 0, "CKR_HOST_MEMORY, nothing locked");
    ok(said(log, "was tried next"), "  and the message names both sizes");

    printf("\nsecure_heap_kb is set\n\n");
    if (write_conf(conf, FULL_KB) != 0) { perror("conf"); return 2; }
    RUN(FULL_KB, 1, conf);
    ok(r.rv == CKR_HOST_MEMORY_ && r.locked == 0, "the default size, set: refused, not reduced");
    ok(said(log, "already locked 4 kB"), "  the message says what is locked");
    ok(said(log, "falls back to"), "  and what to change");
    if (write_conf(conf, HALF_KB) != 0) { perror("conf"); return 2; }
    RUN(FULL_KB, 1, conf);
    ok(r.rv == CKR_OK_ && r.locked == HALF_KB, "half of it, set: taken");
    ok(!said(log, "NOTE : the secure heap"), "  without a note");

    fclose(log);
    unlink(conf);
    rmdir(dir);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
