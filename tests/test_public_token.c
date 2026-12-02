/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_public_token.c --- public token objects without a login (#45, 2.10.0).
 *
 * PKCS#11 v3.2 §5.6: a R/W public session has read/write access to public
 * token objects. Without a login the module has no key to the encrypted
 * store, so such an object is written in clear in the public section of the
 * token file, marked pending, and the next login takes it into the store.
 *
 *   (M) without a login: a public key, a public data object and a public
 *       secret key that is not sensitive are made as token objects; a private
 *       key, a sensitive secret key and a generated key left sensitive are
 *       refused; a R/O session cannot make one;
 *   (C) a pending object is renamed, cannot be made sensitive, and is
 *       destroyed; an object already in the encrypted store is read-only;
 *   (V) another C_Initialize, no login: the pending objects are found, the
 *       destroyed one is not;
 *   (P) another process makes one while this one is logged in, and this one
 *       writes the store: neither loses the other's object;
 *   (L) a login takes them in: found once each, read-only again before the
 *       next login, still there after it.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

#define CKR_OK                 0UL
#define CKR_SESSION_READ_ONLY  0xB5UL
#define CKR_USER_NOT_LOGGED_IN 0x101UL
#define CKF_RW                 6UL
#define CKF_RO                 4UL
#define CKO_DATA               0UL
#define CKO_PUBLIC_KEY         2UL
#define CKO_PRIVATE_KEY        3UL
#define CKO_SECRET_KEY         4UL
#define CKK_EC                 3UL
#define CKK_GENERIC_SECRET     0x10UL
#define CKK_AES                0x1FUL
#define CKA_CLASS              0x0UL
#define CKA_TOKEN              0x1UL
#define CKA_PRIVATE            0x2UL
#define CKA_LABEL              0x3UL
#define CKA_VALUE              0x11UL
#define CKA_KEY_TYPE           0x100UL
#define CKA_SENSITIVE          0x103UL
#define CKA_SIGN               0x108UL
#define CKA_VERIFY             0x10AUL
#define CKA_VALUE_LEN          0x161UL
#define CKA_EC_PARAMS          0x180UL
#define CKA_EC_POINT           0x181UL
#define CKM_AES_KEY_GEN        0x1080UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-70s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_RV (*C_Initialize)(void*);
static CK_RV (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
static CK_RV (*C_CloseSession)(CK_SESSION_HANDLE);
static CK_RV (*C_Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);
static CK_RV (*C_DestroyObject)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE);
static CK_RV (*C_GenerateKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_ATTRIBUTE*,CK_ULONG,
                              CK_OBJECT_HANDLE*);
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_SetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_FindObjects)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE*,CK_ULONG,CK_ULONG*);
static CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);

static CK_BYTE T = 1, F = 0;
static CK_ULONG c_data = CKO_DATA, c_sec = CKO_SECRET_KEY, c_pub = CKO_PUBLIC_KEY,
                c_prv = CKO_PRIVATE_KEY;
static CK_ULONG k_gen = CKK_GENERIC_SECRET, k_ec = CKK_EC, k_aes = CKK_AES;
static CK_BYTE key[32] = { 4, 5, 6 };
static CK_BYTE p256[] = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
/* 7G on P-256, the public key of d = 7, as a DER OCTET STRING. */
static CK_BYTE point7[] = { 0x04, 0x41, 0x04,
    0x8e,0x53,0x3b,0x6f,0xa0,0xbf,0x7b,0x46,0x25,0xbb,0x30,0x66,0x7c,0x01,0xfb,0x60,
    0x7e,0xf9,0xf8,0xb8,0xa8,0x0f,0xef,0x5b,0x30,0x06,0x28,0x70,0x31,0x87,0xb2,0xa3,
    0x73,0xeb,0x1d,0xbd,0xe0,0x33,0x18,0x36,0x6d,0x06,0x9f,0x83,0xa6,0xf5,0x90,0x00,
    0x53,0xc7,0x36,0x33,0xcb,0x04,0x1b,0x21,0xc5,0x5e,0x1a,0x86,0xc1,0xf4,0x00,0xb4 };
static CK_BYTE d7[32] = { [31] = 7 };

static CK_RV pubkey(CK_SESSION_HANDLE s, const char *label, CK_OBJECT_HANDLE *h) {
    CK_ATTRIBUTE t[] = { {CKA_CLASS,&c_pub,sizeof c_pub}, {CKA_KEY_TYPE,&k_ec,sizeof k_ec},
        {CKA_TOKEN,&T,1}, {CKA_VERIFY,&T,1}, {CKA_EC_PARAMS,p256,sizeof p256},
        {CKA_EC_POINT,point7,sizeof point7}, {CKA_LABEL,(void*)label,strlen(label)} };
    return C_CreateObject(s, t, 7, h);
}

/* Objects whose CKA_LABEL is `label`, or -1. */
static long count_label(CK_SESSION_HANDLE s, const char *label) {
    CK_ATTRIBUTE a = { CKA_LABEL, (void*)label, strlen(label) };
    CK_OBJECT_HANDLE h[8];
    CK_ULONG n = 0;
    if (C_FindObjectsInit(s, &a, 1) != CKR_OK) return -1;
    CK_RV rv = C_FindObjects(s, h, 8, &n);
    (void)C_FindObjectsFinal(s);
    return rv == CKR_OK ? (long)n : -1;
}

/* The first object whose CKA_LABEL is `label`, or 0. */
static CK_OBJECT_HANDLE find_label(CK_SESSION_HANDLE s, const char *label) {
    CK_ATTRIBUTE a = { CKA_LABEL, (void*)label, strlen(label) };
    CK_OBJECT_HANDLE h = 0;
    CK_ULONG n = 0;
    if (C_FindObjectsInit(s, &a, 1) != CKR_OK) return 0;
    if (C_FindObjects(s, &h, 1, &n) != CKR_OK || n != 1) h = 0;
    (void)C_FindObjectsFinal(s);
    return h;
}

static int read_bool(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ULONG type) {
    CK_BYTE v = 0xFF;
    CK_ATTRIBUTE a = { type, &v, 1 };
    if (C_GetAttributeValue(s, h, &a, 1) != CKR_OK) return -1;
    return v ? 1 : 0;
}

static CK_RV rename_to(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, const char *label) {
    CK_ATTRIBUTE a = { CKA_LABEL, (void*)label, strlen(label) };
    return C_SetAttributeValue(s, h, &a, 1);
}

/* (P), in a process of its own: a public key as a token object, no login. */
static int child_run(void) {
    if (C_Initialize(NULL)) return 2;
    CK_SESSION_HANDLE s = 0;
    CK_OBJECT_HANDLE h = 0;
    if (C_OpenSession(0, CKF_RW, NULL, NULL, &s)) return 2;
    CK_RV rv = pubkey(s, "from-child", &h);
    (void)C_CloseSession(s);
    (void)C_Finalize(NULL);
    return rv == CKR_OK ? 0 : 1;
}

int main(int argc, char **argv)
{
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) *(void**)&n = dlsym(lib, #n)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_CloseSession); SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN);
    SYM(C_CreateObject); SYM(C_DestroyObject); SYM(C_GenerateKey);
    SYM(C_GetAttributeValue); SYM(C_SetAttributeValue);
    SYM(C_FindObjectsInit); SYM(C_FindObjects); SYM(C_FindObjectsFinal);
    if (!C_DestroyObject || !C_GenerateKey || !C_FindObjectsFinal || !C_SetAttributeValue) {
        fprintf(stderr, "missing symbols\n"); return 2;
    }
    if (argc > 1 && strcmp(argv[1], "child") == 0) return child_run();

    printf("Public token objects without a login (#45)\n\n");
    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "pubtok", 6);
    if (C_Initialize(NULL)) { fprintf(stderr, "C_Initialize\n"); return 2; }
    if (C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)) { fprintf(stderr, "C_InitToken\n"); return 2; }
    CK_SESSION_HANDLE s = 0;
    if (C_OpenSession(0, CKF_RW, NULL, NULL, &s)) { fprintf(stderr, "C_OpenSession\n"); return 2; }
    if (C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) { fprintf(stderr, "SO\n"); return 2; }
    (void)C_Logout(s);
    /* A public key in the encrypted store, made by the user. */
    CK_OBJECT_HANDLE hst = 0, x = 0;
    if (C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN))
        || pubkey(s, "stored", &hst)) { fprintf(stderr, "stored\n"); return 2; }
    (void)C_Logout(s);

    /* (M) */
    CK_OBJECT_HANDLE hp = 0, hd = 0, hs = 0, hg = 0, hx = 0;
    ok(pubkey(s, "pub-pending", &hp) == CKR_OK && read_bool(s, hp, CKA_TOKEN) == 1
       && read_bool(s, hp, CKA_PRIVATE) == 0,
       "(M) EC public key, token object: made, public");
    {
        CK_ATTRIBUTE t[] = { {CKA_CLASS,&c_data,sizeof c_data}, {CKA_TOKEN,&T,1},
            {CKA_PRIVATE,&F,1}, {CKA_VALUE,(void*)"data",4}, {CKA_LABEL,(void*)"data-pending",12} };
        ok(C_CreateObject(s, t, 5, &hd) == CKR_OK && read_bool(s, hd, CKA_PRIVATE) == 0,
           "(M) data object, token, CKA_PRIVATE=FALSE: made");
    }
    {
        CK_ATTRIBUTE t[] = { {CKA_CLASS,&c_sec,sizeof c_sec}, {CKA_KEY_TYPE,&k_gen,sizeof k_gen},
            {CKA_TOKEN,&T,1}, {CKA_PRIVATE,&F,1}, {CKA_VALUE,key,sizeof key},
            {CKA_LABEL,(void*)"sec-pending",11}, {CKA_SENSITIVE,&T,1} };
        ok(C_CreateObject(s, t, 6, &hs) == CKR_OK && read_bool(s, hs, CKA_SENSITIVE) == 0,
           "(M) secret key, token, CKA_PRIVATE=FALSE, not sensitive: made");
        ok(C_CreateObject(s, t, 7, &x) == CKR_USER_NOT_LOGGED_IN,
           "(M) the same, CKA_SENSITIVE=TRUE: refused");
    }
    {
        CK_ATTRIBUTE t[] = { {CKA_CLASS,&c_prv,sizeof c_prv}, {CKA_KEY_TYPE,&k_ec,sizeof k_ec},
            {CKA_TOKEN,&T,1}, {CKA_SIGN,&T,1}, {CKA_EC_PARAMS,p256,sizeof p256},
            {CKA_VALUE,d7,sizeof d7}, {CKA_PRIVATE,&F,1}, {CKA_SENSITIVE,&F,1} };
        ok(C_CreateObject(s, t, 8, &x) == CKR_USER_NOT_LOGGED_IN,
           "(M) EC private key, token, CKA_PRIVATE=FALSE: refused");
    }
    {
        CK_ULONG vl = 16;
        CK_MECHANISM kg = { CKM_AES_KEY_GEN, NULL, 0 };
        CK_ATTRIBUTE t[] = { {CKA_CLASS,&c_sec,sizeof c_sec}, {CKA_KEY_TYPE,&k_aes,sizeof k_aes},
            {CKA_VALUE_LEN,&vl,sizeof vl}, {CKA_TOKEN,&T,1}, {CKA_PRIVATE,&F,1},
            {CKA_LABEL,(void*)"gen-pending",11}, {CKA_SENSITIVE,&F,1} };
        ok(C_GenerateKey(s, &kg, t, 6, &x) == CKR_USER_NOT_LOGGED_IN,
           "(M) C_GenerateKey, token, public, sensitive by default: refused");
        ok(C_GenerateKey(s, &kg, t, 7, &hg) == CKR_OK && read_bool(s, hg, CKA_TOKEN) == 1,
           "(M) C_GenerateKey, token, public, CKA_SENSITIVE=FALSE: made");
    }
    {
        CK_SESSION_HANDLE ro = 0;
        ok(C_OpenSession(0, CKF_RO, NULL, NULL, &ro) == CKR_OK
           && pubkey(ro, "ro", &x) == CKR_SESSION_READ_ONLY,
           "(M) a R/O session cannot make one");
        (void)C_CloseSession(ro);
    }

    /* (C) */
    ok(rename_to(s, hs, "sec-renamed") == CKR_OK, "(C) a pending object is renamed");
    {
        CK_ATTRIBUTE a = { CKA_SENSITIVE, &T, 1 };
        ok(C_SetAttributeValue(s, hs, &a, 1) == CKR_USER_NOT_LOGGED_IN
           && read_bool(s, hs, CKA_SENSITIVE) == 0,
           "(C) it cannot be made sensitive without a login");
    }
    ok(pubkey(s, "gone", &hx) == CKR_OK && C_DestroyObject(s, hx) == CKR_OK,
       "(C) a pending object is destroyed");
    ok(rename_to(s, hst, "changed") == CKR_USER_NOT_LOGGED_IN,
       "(C) an object in the encrypted store is not renamed");
    ok(C_DestroyObject(s, hst) == CKR_USER_NOT_LOGGED_IN,
       "(C) nor destroyed");
    (void)C_CloseSession(s);
    (void)C_Finalize(NULL);

    /* (V) */
    if (C_Initialize(NULL) || C_OpenSession(0, CKF_RW, NULL, NULL, &s)) {
        fprintf(stderr, "C_Initialize (V)\n"); return 2;
    }
    ok(count_label(s, "pub-pending") == 1 && count_label(s, "sec-renamed") == 1
       && count_label(s, "data-pending") == 1 && count_label(s, "gen-pending") == 1,
       "(V) another C_Initialize: the pending objects are found");
    ok(count_label(s, "gone") == 0 && count_label(s, "sec-pending") == 0,
       "(V) the destroyed one is not, nor the old label");
    ok(count_label(s, "stored") == 1, "(V) the stored public key is found");

    /* (P) */
    ok(C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN)) == CKR_OK, "(P) the user logs in");
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        char *const av[] = { argv[0], (char *)"child", NULL };
        execv("/proc/self/exe", av);
        _exit(3);
    }
    int st = 0;
    ok(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
       "(P) another process makes a public token object without a login");
    ok(pubkey(s, "parent", &x) == CKR_OK,
       "(P) this one, logged in, writes the store");
    ok(count_label(s, "from-child") == 1 && count_label(s, "pub-pending") == 1,
       "(P) the other process's object is in it, once");
    (void)C_Logout(s);
    (void)C_CloseSession(s);
    (void)C_Finalize(NULL);

    /* (L) */
    if (C_Initialize(NULL) || C_OpenSession(0, CKF_RW, NULL, NULL, &s)) {
        fprintf(stderr, "C_Initialize (L)\n"); return 2;
    }
    hp = find_label(s, "pub-pending");
    ok(hp != 0 && rename_to(s, hp, "changed") == CKR_USER_NOT_LOGGED_IN,
       "(L) taken into the store: read-only before the next login");
    ok(count_label(s, "from-child") == 1 && count_label(s, "parent") == 1,
       "(L) both processes' objects are found before the next login");
    (void)C_CloseSession(s);
    (void)C_Finalize(NULL);
    if (C_Initialize(NULL) || C_OpenSession(0, CKF_RW, NULL, NULL, &s)) {
        fprintf(stderr, "C_Initialize (L2)\n"); return 2;
    }
    ok(C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN)) == CKR_OK, "(L) the user logs in again");
    ok(count_label(s, "pub-pending") == 1 && count_label(s, "sec-renamed") == 1
       && count_label(s, "data-pending") == 1 && count_label(s, "gen-pending") == 1
       && count_label(s, "from-child") == 1 && count_label(s, "parent") == 1
       && count_label(s, "stored") == 1,
       "(L) every object is in the store, once");
    ok(count_label(s, "gone") == 0, "(L) the destroyed one is not");
    hs = find_label(s, "sec-renamed");
    ok(hs != 0 && read_bool(s, hs, CKA_PRIVATE) == 0 && read_bool(s, hs, CKA_TOKEN) == 1,
       "(L) the secret key is still a public token object");
    (void)C_Logout(s);
    (void)C_CloseSession(s);
    (void)C_Finalize(NULL);

    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
