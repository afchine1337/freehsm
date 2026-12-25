/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_session_slots.c --- sessions belong to a slot: C_CloseAllSessions
 * (#72) and the counts C_GetTokenInfo gives (#73).
 *
 * C_CloseAllSessions refused every slot but 0, and on slot 0 closed the
 * sessions of all of them. C_GetTokenInfo gave 128 sessions where 127 can be
 * opened, and 0 open whatever was open.
 *
 * Two tokens, in slots 0 and 1, the user logged in on both:
 *   (C) the counts are each slot's own, the read-write ones apart, and
 *       follow C_OpenSession and C_CloseSession;
 *   (S) C_CloseAllSessions(1) closes slot 1's sessions and leaves slot 0's,
 *       its login included; then the same the other way round;
 *   (E) a slot without a session or without a token is CKR_OK, a slot that
 *       does not exist CKR_SLOT_ID_INVALID;
 *   (L) sessions open up to the maximum advertised, over the two slots, and
 *       the next is CKR_SESSION_COUNT.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_SLOT_ID slotID; CK_ULONG state; CK_FLAGS flags;
                 CK_ULONG ulDeviceError; } CK_SESSION_INFO;
typedef struct {
    CK_BYTE label[32], manufacturerID[32], model[16], serialNumber[16];
    CK_FLAGS flags;
    CK_ULONG ulMaxSessionCount, ulSessionCount, ulMaxRwSessionCount,
             ulRwSessionCount, ulMaxPinLen, ulMinPinLen, ulTotalPublicMemory,
             ulFreePublicMemory, ulTotalPrivateMemory, ulFreePrivateMemory;
    CK_BYTE hardwareVersion[2], firmwareVersion[2], utcTime[16];
} CK_TOKEN_INFO;

#define CKR_OK                      0x000UL
#define CKR_SLOT_ID_INVALID         0x003UL
#define CKR_SESSION_COUNT           0x0B1UL
#define CKR_SESSION_HANDLE_INVALID  0x0B3UL
#define CKF_RO                      4UL
#define CKF_RW                      6UL
#define CKU_SO                      0UL
#define CKU_USER                    1UL
#define CKS_RO_PUBLIC               0UL
#define CKS_RW_USER                 3UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"
#define CAP      8192

static CK_RV (*C_Initialize)(void*), (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID, CK_BYTE*, CK_ULONG, CK_BYTE*);
static CK_RV (*C_GetTokenInfo)(CK_SLOT_ID, CK_TOKEN_INFO*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
static CK_RV (*C_CloseSession)(CK_SESSION_HANDLE);
static CK_RV (*C_CloseAllSessions)(CK_SLOT_ID);
static CK_RV (*C_GetSessionInfo)(CK_SESSION_HANDLE, CK_SESSION_INFO*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_SESSION_HANDLE open_on(CK_SLOT_ID slot, CK_FLAGS f) {
    CK_SESSION_HANDLE s = 0;
    CK_RV rv = C_OpenSession(slot, f, NULL, NULL, &s);
    if (rv) { printf("  C_OpenSession(%lu): 0x%lx\n", slot, rv); fails++; return 0; }
    return s;
}
static int counts(CK_SLOT_ID slot, CK_ULONG all, CK_ULONG rw) {
    CK_TOKEN_INFO ti; memset(&ti, 0xAA, sizeof ti);
    CK_RV rv = C_GetTokenInfo(slot, &ti);
    if (rv == CKR_OK && ti.ulSessionCount == all && ti.ulRwSessionCount == rw) return 1;
    printf("    slot %lu: 0x%lx, %lu open, %lu read-write; expected %lu and %lu\n",
           slot, rv, ti.ulSessionCount, ti.ulRwSessionCount, all, rw);
    return 0;
}
/* The session's state, or -1 when the handle is no longer one. */
static long state(CK_SESSION_HANDLE s) {
    CK_SESSION_INFO si; memset(&si, 0, sizeof si);
    CK_RV rv = C_GetSessionInfo(s, &si);
    return rv == CKR_OK ? (long)si.state : rv == CKR_SESSION_HANDLE_INVALID ? -1 : -2;
}
static int make_token(CK_SLOT_ID slot) {
    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "slots", 5);
    if (C_InitToken(slot, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)) return 0;
    CK_SESSION_HANDLE s = open_on(slot, CKF_RW);
    return s && C_Login(s, CKU_SO, (CK_BYTE*)SO_PIN, strlen(SO_PIN)) == CKR_OK
        && C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN)) == CKR_OK
        && C_CloseSession(s) == CKR_OK;
}
static CK_SESSION_HANDLE user_on(CK_SLOT_ID slot) {
    CK_SESSION_HANDLE s = open_on(slot, CKF_RW);
    CK_RV rv = C_Login(s, CKU_USER, (CK_BYTE*)USER_PIN, strlen(USER_PIN));
    if (rv) { printf("  C_Login(slot %lu): 0x%lx\n", slot, rv); fails++; }
    return s;
}

int main(void) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_GetTokenInfo);
    SYM(C_OpenSession); SYM(C_CloseSession); SYM(C_CloseAllSessions);
    SYM(C_GetSessionInfo); SYM(C_Login); SYM(C_InitPIN);

    printf("Sessions and slots (#72, #73)\n\n");
    if (C_Initialize(NULL)) { fprintf(stderr, "C_Initialize\n"); return 2; }
    if (!make_token(0) || !make_token(1)) { fprintf(stderr, "tokens\n"); return 2; }

    /* --- (C) the counts --------------------------------------------------- */
    ok(counts(0, 0, 0) && counts(1, 0, 0), "(C) nothing open: 0 on both slots");
    CK_SESSION_HANDLE a0 = user_on(0), a1 = open_on(0, CKF_RO), a2 = open_on(0, CKF_RO);
    CK_SESSION_HANDLE b0 = user_on(1), b1 = open_on(1, CKF_RO);
    ok(counts(0, 3, 1), "(C) slot 0: three open, one of them read-write");
    ok(counts(1, 2, 1), "(C) slot 1: two open, one of them read-write");
    ok(C_CloseSession(a2) == CKR_OK && counts(0, 2, 1) && counts(1, 2, 1),
       "(C) one closed on slot 0: one less there, slot 1 unchanged");

    /* --- (S) one slot's sessions ------------------------------------------ */
    ok(C_CloseAllSessions(1) == CKR_OK, "(S) C_CloseAllSessions(1): CKR_OK");
    ok(state(b0) == -1 && state(b1) == -1 && counts(1, 0, 0),
       "(S)   slot 1's sessions are closed");
    ok(state(a0) == (long)CKS_RW_USER && state(a1) >= 0 && counts(0, 2, 1),
       "(S)   slot 0's are open, the user still logged in");
    b1 = open_on(1, CKF_RO);
    ok(state(b1) == (long)CKS_RO_PUBLIC, "(S)   slot 1's login ended with its last session");
    (void)C_CloseSession(b1);

    b0 = user_on(1);
    ok(C_CloseAllSessions(0) == CKR_OK, "(S) C_CloseAllSessions(0): CKR_OK");
    ok(state(a0) == -1 && state(a1) == -1 && counts(0, 0, 0),
       "(S)   slot 0's sessions are closed");
    ok(state(b0) == (long)CKS_RW_USER && counts(1, 1, 1),
       "(S)   slot 1's is open, the user still logged in");

    /* --- (E) the edges ---------------------------------------------------- */
    ok(C_CloseAllSessions(0) == CKR_OK, "(E) a slot with no session open: CKR_OK");
    ok(C_CloseAllSessions(3) == CKR_OK, "(E) a slot with no token: CKR_OK");
    ok(C_CloseAllSessions(4) == CKR_SLOT_ID_INVALID
       && C_CloseAllSessions((CK_SLOT_ID)-1) == CKR_SLOT_ID_INVALID,
       "(E) a slot that does not exist: CKR_SLOT_ID_INVALID");
    ok(counts(1, 1, 1), "(E)   and nothing was closed on slot 1");

    /* --- (L) the limit ---------------------------------------------------- */
    CK_TOKEN_INFO ti; memset(&ti, 0, sizeof ti);
    (void)C_GetTokenInfo(0, &ti);
    CK_RV last = CKR_OK; CK_ULONG n = 1;          /* b0 */
    for (; n < CAP; n++) {
        CK_SESSION_HANDLE s = 0;
        last = C_OpenSession(n & 1, CKF_RW, NULL, NULL, &s);
        if (last) break;
    }
    printf("    %lu opened over two slots, %lu advertised, then 0x%lx\n",
           n, ti.ulMaxSessionCount, last);
    ok(n == ti.ulMaxSessionCount && n == ti.ulMaxRwSessionCount,
       "(L) as many sessions open as the token advertises");
    ok(last == CKR_SESSION_COUNT, "(L) the next is CKR_SESSION_COUNT");
    ok(C_CloseSession(b0) == CKR_OK && (b0 = open_on(1, CKF_RW)) != 0,
       "(L) one closed, one can be opened");
    ok(C_CloseAllSessions(0) == CKR_OK && C_CloseAllSessions(1) == CKR_OK
       && counts(0, 0, 0) && counts(1, 0, 0), "(L) all closed, slot by slot");

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
