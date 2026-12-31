/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_find_label_id.c --- a search by a CKA_LABEL or CKA_ID no object has.
 *
 * C_FindObjectsInit left out a CKA_ID above 32 bytes, and so returned every
 * object that the rest of the template matched. It cut a CKA_LABEL at 63 bytes
 * or at its first NUL, and so found the objects with that beginning. The calls
 * that make an object cut its label the same way and answered CKR_OK: such a
 * label is refused now. NULs at the end are still dropped on both sides.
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
#define CKR_BAD_VALUE   0x013UL   /* CKR_ATTRIBUTE_VALUE_INVALID */
#define CKF_RW          6UL
#define CKA_CLASS       0x000UL
#define CKA_TOKEN       0x001UL
#define CKA_LABEL       0x003UL
#define CKA_VALUE       0x011UL
#define CKA_ID          0x102UL
#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static CK_RV (*C_Initialize)(void*), (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID, CK_BYTE*, CK_ULONG, CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_CopyObject)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG,
                             CK_OBJECT_HANDLE*);
static CK_RV (*C_GenerateKey)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_ATTRIBUTE*, CK_ULONG,
                              CK_OBJECT_HANDLE*);
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
static CK_RV (*C_SetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
static CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
static CK_RV (*C_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE*, CK_ULONG, CK_ULONG*);
static CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}
static CK_SESSION_HANDLE s;
static CK_BYTE no = 0;

/* A data object with this label or id. */
static CK_RV make(CK_ULONG type, const void *v, CK_ULONG n, CK_OBJECT_HANDLE *h) {
    CK_ULONG cls = 0 /* CKO_DATA */;
    CK_BYTE val[4] = { 1, 2, 3, 4 }, buf[256];
    memcpy(buf, v, n);
    CK_ATTRIBUTE t[] = { { CKA_CLASS, &cls, sizeof cls }, { CKA_TOKEN, &no, 1 },
                         { CKA_VALUE, val, sizeof val }, { type, buf, n } };
    return C_CreateObject(s, t, 4, h);
}

/* How many objects a search by this one attribute finds; -1 on an error. *is
 * says whether h is among them. */
static int find(CK_ULONG type, const void *v, CK_ULONG n, CK_OBJECT_HANDLE h, int *is) {
    CK_BYTE buf[256];
    CK_OBJECT_HANDLE got[16];
    CK_ULONG k = 0;
    memcpy(buf, v, n);
    CK_ATTRIBUTE t = { type, buf, n };
    *is = 0;
    if (C_FindObjectsInit(s, &t, 1) != CKR_OK) return -1;
    CK_RV rv = C_FindObjects(s, got, 16, &k);
    if (C_FindObjectsFinal(s) != CKR_OK || rv != CKR_OK) return -1;
    for (CK_ULONG i = 0; i < k; i++) if (got[i] == h) *is = 1;
    return (int)k;
}

int main(void) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN);
    SYM(C_CreateObject);
    SYM(C_CopyObject);
    SYM(C_GenerateKey);
    SYM(C_GetAttributeValue);
    SYM(C_SetAttributeValue);
    SYM(C_FindObjectsInit);
    SYM(C_FindObjects);
    SYM(C_FindObjectsFinal);

    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "find", 4);
    if (C_Initialize(NULL)
        || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)
        || C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "token setup\n"); return 2; }

    printf("A search by a label or an id that no object has\n\n");
    CK_BYTE x[256]; memset(x, 'x', sizeof x);
    CK_OBJECT_HANDLE id32 = 0, l63 = 0, abc = 0, h = 0;
    int is = 0;
    if (make(CKA_ID, x, 32, &id32) || make(CKA_LABEL, x, 63, &l63)
        || make(CKA_LABEL, "abc", 3, &abc)) { fprintf(stderr, "objects\n"); return 2; }

    ok(find(CKA_ID, x, 32, id32, &is) == 1 && is, "an id of 32 bytes is found");
    ok(find(CKA_ID, x, 31, id32, &is) == 0, "its first 31 bytes find nothing");
    ok(find(CKA_ID, x, 33, id32, &is) == 0, "an id of 33 bytes finds nothing");
    ok(find(CKA_ID, x, 256, id32, &is) == 0, "nor one of 256");
    ok(find(CKA_LABEL, x, 63, l63, &is) == 1 && is, "a label of 63 bytes is found");
    ok(find(CKA_LABEL, x, 64, l63, &is) == 0, "a label of 64 bytes finds nothing");
    ok(find(CKA_LABEL, x, 256, l63, &is) == 0, "nor one of 256");
    ok(find(CKA_LABEL, "abc", 3, abc, &is) == 1 && is, "\"abc\" is found");
    ok(find(CKA_LABEL, "abc\0one", 7, abc, &is) == 0, "\"abc\", a NUL and more finds nothing");
    ok(find(CKA_LABEL, "abc\0\0", 5, abc, &is) == 1 && is, "NULs at the end do not count");

    printf("\nA label that cannot be kept is refused\n\n");
    ok(make(CKA_LABEL, x, 64, &h) == CKR_BAD_VALUE, "C_CreateObject, 64 bytes");
    ok(make(CKA_LABEL, "abc\0one", 7, &h) == CKR_BAD_VALUE, "C_CreateObject, a NUL inside");
    CK_ATTRIBUTE l = { CKA_LABEL, x, 64 };
    ok(C_SetAttributeValue(s, abc, &l, 1) == CKR_BAD_VALUE, "C_SetAttributeValue");
    ok(find(CKA_LABEL, "abc", 3, abc, &is) == 1 && is, "  and the object keeps its label");
    ok(C_CopyObject(s, abc, &l, 1, &h) == CKR_BAD_VALUE, "C_CopyObject");
    CK_ULONG len = 32;
    CK_ATTRIBUTE g[] = { { 0x161UL /* CKA_VALUE_LEN */, &len, sizeof len },
                         { CKA_TOKEN, &no, 1 }, { CKA_LABEL, x, 64 } };
    CK_MECHANISM gen = { 0x1080UL /* CKM_AES_KEY_GEN */, NULL, 0 };
    ok(C_GenerateKey(s, &gen, g, 3, &h) == CKR_BAD_VALUE, "C_GenerateKey");
    g[2].ulValueLen = 63;
    ok(C_GenerateKey(s, &gen, g, 3, &h) == CKR_OK, "  and it takes 63 bytes");

    CK_BYTE back[64];
    CK_ATTRIBUTE r = { CKA_LABEL, back, sizeof back };
    ok(make(CKA_LABEL, "end\0", 4, &h) == CKR_OK
       && C_GetAttributeValue(s, h, &r, 1) == CKR_OK
       && r.ulValueLen == 3 && memcmp(back, "end", 3) == 0,
       "a label with its terminator is taken, and read without it");

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
