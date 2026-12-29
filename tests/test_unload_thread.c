/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_unload_thread.c --- a thread that used the module ends after the
 * application has closed it with dlclose.
 *
 * OpenSSL runs a handler as such a thread ends, and the handler reads the
 * module's library context. The module therefore stays mapped (-z nodelete in
 * the Makefile): checked here, then the thread ends, and the module is opened
 * again and works. A crash is the failure.
 * ======================================================================== */
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

#define CKR_OK          0x000UL
#define CKF_RW          6UL
#define CKA_CLASS       0x000UL
#define CKA_TOKEN       0x001UL
#define CKA_VALUE       0x011UL
#define CKA_KEY_TYPE    0x100UL
#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static CK_RV (*C_Initialize)(void*), (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID, CK_BYTE*, CK_ULONG, CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_GenerateRandom)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_CloseSession)(CK_SESSION_HANDLE);

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}
static CK_SESSION_HANDLE s;

static pthread_barrier_t used, closed;
static CK_RV worker_rv = 1;
static void *worker(void *arg) {
    (void)arg;
    CK_SESSION_HANDLE w = 0;
    CK_BYTE r[32];
    worker_rv = C_OpenSession(0, CKF_RW, NULL, NULL, &w);
    if (worker_rv == CKR_OK) worker_rv = C_GenerateRandom(w, r, sizeof r);
    if (worker_rv == CKR_OK) worker_rv = C_CloseSession(w);
    pthread_barrier_wait(&used);
    pthread_barrier_wait(&closed);      /* no call to the module from here on */
    return NULL;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);   /* what was reached, if it crashes */
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN);
    SYM(C_GenerateRandom);
    SYM(C_CloseSession);

    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "unload", 6);
    if (C_Initialize(NULL)
        || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)
        || C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "token setup\n"); return 2; }

    printf("A thread that outlives the module\n\n");
    pthread_t th;
    pthread_barrier_init(&used, NULL, 2);
    pthread_barrier_init(&closed, NULL, 2);
    if (pthread_create(&th, NULL, worker, NULL)) { fprintf(stderr, "thread\n"); return 2; }
    pthread_barrier_wait(&used);
    ok(worker_rv == CKR_OK, "a thread used the module");
    ok(C_Finalize(NULL) == CKR_OK, "C_Finalize");
    ok(dlclose(lib) == 0, "dlclose");
    void *still = dlopen("./libfreehsm.so", RTLD_NOW | RTLD_NOLOAD);
    ok(still != NULL, "the module is still in memory");
    if (still) dlclose(still);
    pthread_barrier_wait(&closed);
    pthread_join(th, NULL);
    ok(1, "the thread ended");

    lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_OpenSession); SYM(C_GenerateRandom);
    CK_BYTE r[32];
    ok(C_Initialize(NULL) == CKR_OK && C_OpenSession(0, CKF_RW, NULL, NULL, &s) == CKR_OK
       && C_GenerateRandom(s, r, sizeof r) == CKR_OK, "opened again, it works");

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
