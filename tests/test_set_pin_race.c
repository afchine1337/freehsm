/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_set_pin_race.c --- concurrent C_SetPIN from the same old PIN: one
 * succeeds (#46).
 *
 * The old PIN was checked under one hold of the token mutex and the new one
 * installed under another. Calls from several sessions, each with the
 * current PIN, could all find it, all install their own, and all answer
 * CKR_OK; only the last PIN stored worked. A rotation meant to revoke a
 * leaked PIN could be undone by whoever held it. In any serial order of the
 * calls only the first finds the old PIN, and the others are
 * CKR_PIN_INCORRECT.
 *
 * The module is initialised with CKF_OS_LOCKING_OK, one R/W session per
 * thread, the threads released together by a barrier:
 *   (U) the user's PIN, nobody logged in, over three rounds: one CKR_OK per
 *       round, the others CKR_PIN_INCORRECT; the winner's PIN logs in, a
 *       loser's does not;
 *   (S) the SO's PIN, the SO logged in: the same.
 * The race needs a thread preempted between the two holds, which an idle
 * host rarely does: without the fix this test passed in most runs. It
 * checks that the outcome is a serial one, every time.
 * ======================================================================== */
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { void *CreateMutex, *DestroyMutex, *LockMutex, *UnlockMutex;
                 CK_FLAGS flags; void *pReserved; } CK_C_INITIALIZE_ARGS;

#define CKR_OK                 0x000UL
#define CKR_PIN_INCORRECT      0x0A0UL
#define CKF_RW                 6UL
#define CKF_OS_LOCKING_OK      0x2UL
#define CKU_SO                 0UL
#define CKU_USER               1UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"
#define N        4
#define ROUNDS   3

static CK_RV (*C_Initialize)(void*), (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID, CK_BYTE*, CK_ULONG, CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_SetPIN)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG);

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_RV login(CK_SESSION_HANDLE s, CK_ULONG who, const char *pin) {
    return C_Login(s, who, (CK_BYTE*)pin, strlen(pin));
}

static pthread_barrier_t barrier;
static CK_SESSION_HANDLE sess[N];
static const char *old_pin;
static char new_pin[N][32];
static CK_RV result[N];

static void *worker(void *arg) {
    int i = (int)(intptr_t)arg;
    pthread_barrier_wait(&barrier);
    result[i] = C_SetPIN(sess[i], (CK_BYTE*)old_pin, strlen(old_pin),
                         (CK_BYTE*)new_pin[i], strlen(new_pin[i]));
    return NULL;
}

/* N calls from `from`, to "<prefix><round>-<i>". Returns the winner's index,
 * or -1 when the outcome is not exactly one CKR_OK and N - 1
 * CKR_PIN_INCORRECT. */
static int race(const char *from, const char *prefix, int round) {
    pthread_t th[N];
    old_pin = from;
    for (int i = 0; i < N; i++) {
        snprintf(new_pin[i], sizeof new_pin[i], "%s%d-%d", prefix, round, i);
        result[i] = (CK_RV)-1;
    }
    pthread_barrier_init(&barrier, NULL, N);
    for (int i = 0; i < N; i++) pthread_create(&th[i], NULL, worker, (void*)(intptr_t)i);
    for (int i = 0; i < N; i++) pthread_join(th[i], NULL);
    pthread_barrier_destroy(&barrier);
    int winner = -1, oks = 0, bad = 0;
    for (int i = 0; i < N; i++) {
        if (result[i] == CKR_OK) { oks++; winner = i; }
        else if (result[i] != CKR_PIN_INCORRECT) bad++;
    }
    printf("    round %d: %d CKR_OK, %d other than CKR_PIN_INCORRECT\n", round, oks, bad);
    return oks == 1 && bad == 0 ? winner : -1;
}

int main(void) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) *(void**)&n = dlsym(lib, #n)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_SetPIN);
    if (!C_SetPIN || !C_Logout) { fprintf(stderr, "missing symbols\n"); return 2; }

    printf("Concurrent C_SetPIN from the same old PIN (#46)\n\n");
    CK_C_INITIALIZE_ARGS ia = { NULL, NULL, NULL, NULL, CKF_OS_LOCKING_OK, NULL };
    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "setpinrace", 10);
    if (C_Initialize(&ia)) { fprintf(stderr, "C_Initialize\n"); return 2; }
    if (C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)) { fprintf(stderr, "C_InitToken\n"); return 2; }
    for (int i = 0; i < N; i++)
        if (C_OpenSession(0, CKF_RW, NULL, NULL, &sess[i])) { fprintf(stderr, "C_OpenSession\n"); return 2; }
    if (login(sess[0], CKU_SO, SO_PIN)) { fprintf(stderr, "SO\n"); return 2; }
    if (C_InitPIN(sess[0], (CK_BYTE*)USER_PIN, strlen(USER_PIN))) { fprintf(stderr, "C_InitPIN\n"); return 2; }
    (void)C_Logout(sess[0]);

    /* --- (U) the user's PIN, nobody logged in ---------------------------- */
    char cur[32]; snprintf(cur, sizeof cur, "%s", USER_PIN);
    for (int r = 0; r < ROUNDS; r++) {
        char what[96];
        int w = race(cur, "user-", r);
        snprintf(what, sizeof what, "(U) round %d: one call succeeds, the others CKR_PIN_INCORRECT", r);
        ok(w >= 0, what);
        if (w < 0) break;
        const int loser = (w + 1) % N;
        CK_RV rl = login(sess[0], CKU_USER, new_pin[loser]);
        CK_RV rw = login(sess[0], CKU_USER, new_pin[w]);
        snprintf(what, sizeof what, "(U) round %d: a loser's PIN is refused, the winner's logs in", r);
        ok(rl == CKR_PIN_INCORRECT && rw == CKR_OK, what);
        (void)C_Logout(sess[0]);
        snprintf(cur, sizeof cur, "%s", new_pin[w]);
    }

    /* --- (S) the SO's PIN, the SO logged in ------------------------------ */
    if (login(sess[0], CKU_SO, SO_PIN)) { fprintf(stderr, "SO (S)\n"); return 2; }
    int w = race(SO_PIN, "so-", 0);
    ok(w >= 0, "(S) one call succeeds, the others CKR_PIN_INCORRECT");
    (void)C_Logout(sess[0]);
    if (w >= 0) {
        CK_RV rl = login(sess[0], CKU_SO, new_pin[(w + 1) % N]);
        CK_RV rw = login(sess[0], CKU_SO, new_pin[w]);
        ok(rl == CKR_PIN_INCORRECT && rw == CKR_OK, "(S) a loser's PIN is refused, the winner's logs in");
        (void)C_Logout(sess[0]);
    }

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
