/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_pin_flags.c --- C_GetTokenInfo reports the PIN retry state:
 * CKF_USER_PIN_COUNT_LOW, CKF_USER_PIN_FINAL_TRY, CKF_USER_PIN_LOCKED, and
 * the same three for the SO.
 *
 * Only the LOCKED flags were reported. An application could not tell that
 * the next wrong PIN would lock the token: pkcs11-provider's pinlock test
 * looks for "final user PIN try" and, never seeing it, entered wrong PINs
 * until the token locked.
 *
 * What is asserted (FHSM_PIN_MAX_FAILED wrong PINs lock):
 *   (1) a fresh token: none of the six flags
 *   (2) one wrong user PIN: CKF_USER_PIN_COUNT_LOW only
 *   (3) the right PIN: none again, the count is reset
 *   (4) MAX - 1 wrong user PINs: COUNT_LOW and FINAL_TRY
 *   (5) one more: CKF_USER_PIN_LOCKED, without COUNT_LOW or FINAL_TRY
 *   (6) one wrong SO PIN: CKF_SO_PIN_COUNT_LOW, user flags unchanged
 *
 * The module waits between wrong PINs (500 ms, doubling), so this test takes
 * some ten seconds.
 * ========================================================================= */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

#include "fhsm_common.h"   /* FHSM_PIN_MAX_FAILED */

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;

/* CK_TOKEN_INFO (PKCS#11 v3.2): only the flags are read. */
typedef struct { CK_BYTE major, minor; } CK_VERSION;
typedef struct {
    CK_BYTE label[32], manufacturerID[32], model[16], serialNumber[16];
    CK_FLAGS flags;
    CK_ULONG ulMaxSessionCount, ulSessionCount, ulMaxRwSessionCount,
             ulRwSessionCount, ulMaxPinLen, ulMinPinLen, ulTotalPublicMemory,
             ulFreePublicMemory, ulTotalPrivateMemory, ulFreePrivateMemory;
    CK_VERSION hardwareVersion, firmwareVersion;
    CK_BYTE utcTime[16];
} CK_TOKEN_INFO;

#define CKF_RW                   6UL
#define CKU_SO                   0UL
#define CKU_USER                 1UL
#define CKF_USER_PIN_COUNT_LOW   0x00010000UL
#define CKF_USER_PIN_FINAL_TRY   0x00020000UL
#define CKF_USER_PIN_LOCKED      0x00040000UL
#define CKF_SO_PIN_COUNT_LOW     0x00100000UL
#define CKF_SO_PIN_FINAL_TRY     0x00200000UL
#define CKF_SO_PIN_LOCKED        0x00400000UL
#define USER_BITS (CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY | CKF_USER_PIN_LOCKED)
#define SO_BITS   (CKF_SO_PIN_COUNT_LOW | CKF_SO_PIN_FINAL_TRY | CKF_SO_PIN_LOCKED)

#define SO_PIN   "So-Pin-flags"
#define USER_PIN "Us-Pin-flags"
#define BAD_PIN  "Not-the-PIN!"

static CK_RV (*C_GetTokenInfo)(CK_SLOT_ID, CK_TOKEN_INFO *);
static CK_RV (*C_Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-64s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_FLAGS flags(void) {
    CK_TOKEN_INFO ti;
    memset(&ti, 0, sizeof ti);
    if (C_GetTokenInfo(0, &ti) != 0) return ~0UL;
    return ti.flags & (USER_BITS | SO_BITS);
}

static void bad(CK_SESSION_HANDLE s, CK_ULONG who) {
    (void)C_Login(s, who, (CK_BYTE *)BAD_PIN, strlen(BAD_PIN));
}

int main(void) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    CK_RV (*C_Initialize)(void*);
    CK_RV (*C_InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
    CK_RV (*C_OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
    CK_RV (*C_InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
    #define SYM(n) *(void**)&n = dlsym(lib, #n); \
                   if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; }
    SYM(C_Initialize) SYM(C_InitToken) SYM(C_OpenSession) SYM(C_Login)
    SYM(C_Logout) SYM(C_InitPIN) SYM(C_GetTokenInfo)

    printf("C_GetTokenInfo: the PIN retry flags\n\n");
    CK_SESSION_HANDLE s;
    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "pinflags", 8);
    if (C_Initialize(NULL) || C_InitToken(0, (CK_BYTE *)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, CKU_SO, (CK_BYTE *)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE *)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)) {
        fprintf(stderr, "token setup failed\n"); return 2;
    }
    char what[96];

    /* (1) */
    ok(flags() == 0, "(1) fresh token: no retry flag");

    /* (2) */
    bad(s, CKU_USER);
    snprintf(what, sizeof what, "(2) one wrong user PIN: COUNT_LOW only (0x%lx)", flags());
    ok(flags() == CKF_USER_PIN_COUNT_LOW, what);

    /* (3) */
    ok(C_Login(s, CKU_USER, (CK_BYTE *)USER_PIN, strlen(USER_PIN)) == 0 && flags() == 0,
       "(3) the right PIN: no retry flag");
    C_Logout(s);

    /* (4) */
    for (int i = 0; i < FHSM_PIN_MAX_FAILED - 1; ++i) bad(s, CKU_USER);
    snprintf(what, sizeof what, "(4) MAX - 1 wrong: COUNT_LOW and FINAL_TRY (0x%lx)", flags());
    ok(flags() == (CKF_USER_PIN_COUNT_LOW | CKF_USER_PIN_FINAL_TRY), what);

    /* (5) */
    bad(s, CKU_USER);
    snprintf(what, sizeof what, "(5) MAX wrong: LOCKED only (0x%lx)", flags());
    ok(flags() == CKF_USER_PIN_LOCKED, what);

    /* (6) */
    bad(s, CKU_SO);
    snprintf(what, sizeof what, "(6) one wrong SO PIN: SO COUNT_LOW, user LOCKED (0x%lx)", flags());
    ok(flags() == (CKF_USER_PIN_LOCKED | CKF_SO_PIN_COUNT_LOW), what);

    printf("\n%s : %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return fails ? 1 : 0;
}
