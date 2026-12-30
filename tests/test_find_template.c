/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_find_template.c --- C_FindObjectsInit on a nested template, and on a
 * long value.
 *
 * The search read the object's CKA_UNWRAP_TEMPLATE into a block of heap it had
 * not cleared, and the pointers left there by whatever used the block before
 * were taken for the caller's buffers: the values were written through them.
 * The heap is filled here with entries that point at a canary. The search has
 * to leave it alone, and to find the object by its template, in any order, and
 * by nothing else. A value above 8192 bytes was never found.
 * ======================================================================== */
#include <dlfcn.h>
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
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
static CK_RV (*C_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE*, CK_ULONG, CK_ULONG*);
static CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}
static CK_SESSION_HANDLE s;
static CK_BYTE yes = 1, no = 0;
static CK_ULONG sec = 4 /* CKO_SECRET_KEY */, aes = 0x1F /* CKK_AES */;

static CK_BYTE canary[64];
static void fill_heap(size_t n) {
    void *p[64];
    for (int i = 0; i < 64; i++) {
        CK_ATTRIBUTE *a = p[i] = malloc(n);
        if (!a) exit(2);
        for (size_t k = 0; k < n / sizeof *a; k++) {
            a[k].type = 0; a[k].pValue = canary; a[k].ulValueLen = sizeof canary;
        }
        __asm__ volatile("" : : "r"(a) : "memory");   /* the stores are not dead */
    }
    for (int i = 0; i < 64; i++) free(p[i]);
}
/* The number of objects found, the first in *h; -1 on an error. */
static int find(CK_ATTRIBUTE *t, CK_ULONG n, CK_OBJECT_HANDLE *h) {
    CK_OBJECT_HANDLE f[4]; CK_ULONG c = 0;
    *h = 0;
    if (C_FindObjectsInit(s, t, n) != CKR_OK) return -1;
    CK_RV rv = C_FindObjects(s, f, 4, &c);
    if (C_FindObjectsFinal(s) != CKR_OK || rv != CKR_OK) return -1;
    if (c) *h = f[0];
    return (int)c;
}

int main(void) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN);
    SYM(C_CreateObject);
    SYM(C_FindObjectsInit);
    SYM(C_FindObjects);
    SYM(C_FindObjectsFinal);

    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "findtmpl", 8);
    if (C_Initialize(NULL)
        || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)
        || C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "token setup\n"); return 2; }

    printf("Searching by a nested template, and by a long value\n\n");
    static const CK_ULONG W[] = { 0x40000211UL, 0x40000212UL, 0x40000213UL };
    static const char *const NAME[] = { "CKA_WRAP_TEMPLATE", "CKA_UNWRAP_TEMPLATE",
                                        "CKA_DERIVE_TEMPLATE" };
    CK_BYTE kv[16] = { 3 }, l1[] = "first-label", l2[] = "other-label";
    char what[128];
    for (int w = 0; w < 3; w++) {
        CK_ATTRIBUTE in[]  = { { 0x103UL /* CKA_SENSITIVE */, &yes, 1 }, { 3UL /* CKA_LABEL */, l1, 11 } };
        CK_ATTRIBUTE rev[] = { in[1], in[0] };
        CK_ATTRIBUTE bad[] = { in[0], { 3UL, l2, 11 } };
        CK_ATTRIBUTE dup[] = { in[0], in[0] };
        CK_ATTRIBUTE kt[] = { { CKA_CLASS, &sec, sizeof sec }, { CKA_KEY_TYPE, &aes, sizeof aes },
                              { CKA_VALUE, kv, 16 }, { CKA_TOKEN, &no, 1 },
                              { W[w], in, sizeof in } };
        CK_OBJECT_HANDLE k = 0, h = 0;
        if (C_CreateObject(s, kt, 5, &k)) { fprintf(stderr, "key\n"); return 2; }
        CK_ATTRIBUTE q = { W[w], in, sizeof in };
        memset(canary, 0xA5, sizeof canary);
        fill_heap(sizeof in);
        int n = find(&q, 1, &h), intact = 1;
        for (size_t i = 0; i < sizeof canary; i++) intact &= canary[i] == 0xA5;
        snprintf(what, sizeof what, "%s: nothing written through the heap", NAME[w]);
        ok(intact, what);
        ok(n == 1 && h == k, "  the object is found by it");
        q.pValue = rev; ok(find(&q, 1, &h) == 1 && h == k, "  and in another order");
        q.pValue = bad; ok(find(&q, 1, &h) == 0, "  not by another value");
        q.pValue = dup; ok(find(&q, 1, &h) == 0, "  not by one entry twice");
        q.pValue = in; q.ulValueLen = sizeof in[0];
        ok(find(&q, 1, &h) == 0, "  not by a part of it");
    }

    static CK_BYTE big[20000];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (CK_BYTE)(i * 31 + i / 256);
    CK_ULONG data = 0 /* CKO_DATA */;
    CK_ATTRIBUTE dt[] = { { CKA_CLASS, &data, sizeof data }, { CKA_TOKEN, &no, 1 },
                          { CKA_VALUE, big, sizeof big } };
    CK_OBJECT_HANDLE d = 0, h = 0;
    if (C_CreateObject(s, dt, 3, &d)) { fprintf(stderr, "data object\n"); return 2; }
    ok(find(&dt[2], 1, &h) == 1 && h == d, "a value of 20000 bytes is found");
    big[19999] ^= 1;
    ok(find(&dt[2], 1, &h) == 0, "  and not when its last byte differs");

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
