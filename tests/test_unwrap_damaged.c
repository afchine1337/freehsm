/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 * ======================================================================== */
/* A refused CKM_AES_KEY_WRAP_KWP blob leaves the token and its keys alone.
 *
 * OpenSSL without its fix (3.5.10, 4.1.0) clears 8 bytes more than the
 * plaintext when a KWP blob fails its check. C_UnwrapKey gave it a buffer of
 * exactly the plaintext, in the secure heap, so the first 8 bytes of the next
 * allocation went: the token's DEK, and the next change made every object of
 * the token unreadable, or the value of a key, which went on answering CKR_OK
 * with wrong results. Reported by Denis Mingulov, 2026-12-29.
 *
 * With an OpenSSL that has the fix this passes whatever the module does; CI
 * also runs it with one that has not.
 *
 *   (V) after damaged blobs of several sizes, every key still has its value;
 *   (D) a key is then added, and a new login finds every key, with its value,
 *       without having to recover the store: a login recovers one saved
 *       under a damaged DEK, which would hide the damage here;
 *   (G) an undamaged blob still unwraps.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

#define CKR_OK                   0UL
#define CKR_WRAPPED_KEY_INVALID  0x110UL
#define CKF_RW                   6UL
#define CKM_AES_KEY_WRAP_KWP     0x210BUL
#define CKO_SECRET_KEY           4UL
#define CKK_GENERIC_SECRET       0x10UL
#define CKK_AES                  0x1FUL
#define CKA_CLASS                0x0UL
#define CKA_TOKEN                0x1UL
#define CKA_LABEL                0x3UL
#define CKA_VALUE                0x11UL
#define CKA_KEY_TYPE             0x100UL
#define CKA_SENSITIVE            0x103UL
#define CKA_WRAP                 0x106UL
#define CKA_UNWRAP               0x107UL
#define CKA_EXTRACTABLE          0x162UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"
#define KEYS     12

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_RV (*C_Initialize)(void*);
static CK_RV (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);
static CK_RV (*C_DestroyObject)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE);
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_FindObjects)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE*,CK_ULONG,CK_ULONG*);
static CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);
static CK_RV (*C_WrapKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE,CK_OBJECT_HANDLE,CK_BYTE*,CK_ULONG*);
static CK_RV (*C_UnwrapKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE,CK_BYTE*,CK_ULONG,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);

static CK_BYTE T = 1, F = 0;

/* stderr goes to a file from capture() to repaired(), which says whether a
 * login reported a store saved under a damaged DEK, and passes the rest on. */
static int saved_err = -1;
static FILE *err_file;
static void capture(void) {
    fflush(stderr);
    err_file = tmpfile();
    saved_err = err_file ? dup(2) : -1;
    if (saved_err >= 0) (void)dup2(fileno(err_file), 2);
}
static int repaired(void) {
    static char buf[8192];
    if (saved_err < 0) return -1;
    fflush(stderr);
    (void)dup2(saved_err, 2);
    (void)close(saved_err);
    saved_err = -1;
    rewind(err_file);
    size_t n = fread(buf, 1, sizeof buf - 1, err_file);
    fclose(err_file);
    buf[n] = 0;
    fputs(buf, stderr);
    return strstr(buf, "damaged key, and were recovered") != NULL;
}

/* Key i: AES-256, readable, every byte 0x40 + i, so that no byte is zero. */
static CK_RV make_key(CK_SESSION_HANDLE s, int i, CK_OBJECT_HANDLE *h) {
    CK_ULONG cls = CKO_SECRET_KEY, kt = CKK_AES;
    CK_BYTE v[32];
    char label[16];
    memset(v, 0x40 + i, sizeof v);
    snprintf(label, sizeof label, "key-%d", i);
    CK_ATTRIBUTE t[] = { {CKA_CLASS,&cls,sizeof cls}, {CKA_KEY_TYPE,&kt,sizeof kt},
        {CKA_TOKEN,&T,1}, {CKA_SENSITIVE,&F,1}, {CKA_EXTRACTABLE,&T,1},
        {CKA_WRAP,&T,1}, {CKA_UNWRAP,&T,1}, {CKA_VALUE,v,sizeof v},
        {CKA_LABEL,label,strlen(label)} };
    return C_CreateObject(s, t, 9, h);
}
static int intact(CK_SESSION_HANDLE s, int i) {
    char label[16];
    CK_BYTE v[64], want[32];
    CK_OBJECT_HANDLE h[2];
    CK_ULONG n = 0;
    snprintf(label, sizeof label, "key-%d", i);
    memset(want, 0x40 + i, sizeof want);
    CK_ATTRIBUTE q = { CKA_LABEL, label, strlen(label) }, a = { CKA_VALUE, v, sizeof v };
    if (C_FindObjectsInit(s, &q, 1) != CKR_OK) return 0;
    CK_RV rv = C_FindObjects(s, h, 2, &n);
    (void)C_FindObjectsFinal(s);
    return rv == CKR_OK && n == 1 && C_GetAttributeValue(s, h[0], &a, 1) == CKR_OK
        && a.ulValueLen == 32 && memcmp(v, want, 32) == 0;
}
static int intact_all(CK_SESSION_HANDLE s, int n) {
    int good = 0;
    for (int i = 0; i < n; ++i) good += intact(s, i);
    if (good != n) printf("    %d of %d keys intact\n", good, n);
    return good == n;
}
static CK_RV user_login(CK_SESSION_HANDLE *s) {
    CK_RV rv = C_OpenSession(0, CKF_RW, NULL, NULL, s);
    return rv ? rv : C_Login(*s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN));
}

int main(void)
{
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_CreateObject);
    SYM(C_DestroyObject); SYM(C_GetAttributeValue); SYM(C_FindObjectsInit);
    SYM(C_FindObjects); SYM(C_FindObjectsFinal); SYM(C_WrapKey); SYM(C_UnwrapKey);

    printf("Damaged KWP blobs and the token\n\n");
    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "damaged", 7);
    CK_SESSION_HANDLE s = 0;
    CK_OBJECT_HANDLE h[KEYS + 1] = { 0 };
    int set = C_Initialize(NULL) == CKR_OK
        && C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label) == CKR_OK
        && C_OpenSession(0, CKF_RW, NULL, NULL, &s) == CKR_OK
        && C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN)) == CKR_OK
        && C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN)) == CKR_OK
        && C_Logout(s) == CKR_OK
        && C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN)) == CKR_OK;
    for (int i = 0; set && i < KEYS; ++i) set = make_key(s, i, &h[i]) == CKR_OK;
    if (!set) { fprintf(stderr, "cannot set up the token\n"); return 2; }

    /* Blobs whose plaintext fills a block of the secure heap: 32, 64, ... */
    static const CK_ULONG sizes[] = { 32, 64, 128, 256 };
    static CK_BYTE blob[4][300];
    CK_ULONG blen[4];
    CK_MECHANISM kwp = { CKM_AES_KEY_WRAP_KWP, NULL, 0 };
    CK_ULONG cls = CKO_SECRET_KEY, gen = CKK_GENERIC_SECRET;
    int wrapped = 1;
    for (int i = 0; i < 4; ++i) {
        CK_BYTE v[256];
        CK_OBJECT_HANDLE g = 0;
        memset(v, 0x77, sizeof v);
        CK_ATTRIBUTE t[] = { {CKA_CLASS,&cls,sizeof cls}, {CKA_KEY_TYPE,&gen,sizeof gen},
            {CKA_TOKEN,&F,1}, {CKA_EXTRACTABLE,&T,1}, {CKA_VALUE,v,sizes[i]} };
        blen[i] = sizeof blob[i];
        wrapped &= C_CreateObject(s, t, 5, &g) == CKR_OK
                && C_WrapKey(s, &kwp, h[0], g, blob[i], &blen[i]) == CKR_OK
                && blen[i] == sizes[i] + 8;
        (void)C_DestroyObject(s, g);
    }
    ok(wrapped, "keys of 32, 64, 128 and 256 bytes are wrapped");

    /* In a new process the DEK and the keys were allocated in another order;
     * a new login comes near enough. */
    ok(C_Finalize(NULL) == CKR_OK && C_Initialize(NULL) == CKR_OK
       && user_login(&s) == CKR_OK && intact_all(s, KEYS), "a new login finds the keys");
    CK_OBJECT_HANDLE w = 0, u = 0;
    CK_ULONG n = 0;
    CK_ATTRIBUTE q = { CKA_LABEL, (void*)"key-0", 5 };
    if (C_FindObjectsInit(s, &q, 1) != CKR_OK || C_FindObjects(s, &w, 1, &n) != CKR_OK
        || C_FindObjectsFinal(s) != CKR_OK || n != 1) { fprintf(stderr, "key-0\n"); return 2; }

    CK_ATTRIBUTE ut[] = { {CKA_CLASS,&cls,sizeof cls}, {CKA_KEY_TYPE,&gen,sizeof gen},
                          {CKA_TOKEN,&F,1} };
    int refused = 1;
    for (int r = 0; r < 20; ++r)
        for (int i = 0; i < 4; ++i) {
            CK_BYTE bad[300];
            memcpy(bad, blob[i], blen[i]);
            bad[(CK_ULONG)(8 + r) % blen[i]] ^= 1;
            refused &= C_UnwrapKey(s, &kwp, w, bad, blen[i], ut, 3, &u) == CKR_WRAPPED_KEY_INVALID;
        }
    ok(refused, "80 damaged blobs are refused, CKR_WRAPPED_KEY_INVALID");
    ok(intact_all(s, KEYS), "(V) every key still has its value");

    ok(make_key(s, KEYS, &h[KEYS]) == CKR_OK, "(D) a key is added");
    capture();
    int in = C_Finalize(NULL) == CKR_OK && C_Initialize(NULL) == CKR_OK
          && user_login(&s) == CKR_OK;
    int rep = repaired();
    ok(in, "(D) a new login");
    ok(rep == 0, "(D) finds the store under the token's own key");
    ok(intact_all(s, KEYS + 1), "(D) finds every key, with its value");

    n = 0;
    ok(C_FindObjectsInit(s, &q, 1) == CKR_OK && C_FindObjects(s, &w, 1, &n) == CKR_OK
       && C_FindObjectsFinal(s) == CKR_OK && n == 1
       && C_UnwrapKey(s, &kwp, w, blob[0], blen[0], ut, 3, &u) == CKR_OK,
       "(G) an undamaged blob unwraps");
    (void)C_Finalize(NULL);
    printf("\n%s : %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return fails ? 1 : 0;
}
