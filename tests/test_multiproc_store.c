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
/* Several processes on one token.
 *
 * Each process holds the token in memory and rewrites the whole file on a
 * change. It rewrote it from what it had read at its login: whatever another
 * process had written since was lost, and both had answered CKR_OK.
 *
 * This process logs in and stays logged in. Each step below runs another
 * process that changes the token and ends, then changes the token here, and
 * looks at the result from a third process, which reads the file afresh.
 *
 *   (A) a key made by the other process is still there, and so is ours;
 *   (S) a session object here keeps its handle and value when the other
 *       process's object takes the same number in the file;
 *   (D) a key the other process destroyed does not come back, and its handle
 *       here finds nothing;
 *   (R) a key the other process renamed stays renamed, under its handle here;
 *   (U) a usage the other process took from a key stays taken when this one
 *       takes another;
 *   (E) so do CKA_EXTRACTABLE=FALSE and CKA_COPYABLE=FALSE when this one
 *       changes the attribute kept beside each;
 *   (F) failed logins counted by the other process stay counted;
 *   (P) a PIN the other process changed stays changed;
 *   (N) without a login: a public object the other process destroyed does not
 *       come back, one it made is kept;
 *   (B) four processes each make ten keys at once: forty keys;
 *   (T) the other process re-initializes the token: this one is logged out,
 *       and does not write the old token over the new one.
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

#define CKR_OK                   0UL
#define CKR_OBJECT_HANDLE_INVALID 0x82UL
#define CKR_PIN_INCORRECT        0xA0UL
#define CKR_USER_NOT_LOGGED_IN   0x101UL
#define CKF_RW                   6UL
#define CKF_USER_PIN_COUNT_LOW   0x10000UL
#define CKO_DATA                 0UL
#define CKO_SECRET_KEY           4UL
#define CKK_AES                  0x1FUL
#define CKA_CLASS                0x0UL
#define CKA_TOKEN                0x1UL
#define CKA_PRIVATE              0x2UL
#define CKA_LABEL                0x3UL
#define CKA_VALUE                0x11UL
#define CKA_KEY_TYPE             0x100UL
#define CKA_SENSITIVE            0x103UL
#define CKA_ENCRYPT              0x104UL
#define CKA_DECRYPT              0x105UL
#define CKA_WRAP                 0x106UL
#define CKA_EXTRACTABLE          0x162UL
#define CKA_COPYABLE             0x171UL
#define CKA_WRAP_WITH_TRUSTED    0x210UL

#define SO_PIN    "sopin1234"
#define USER_PIN  "userpin1234"
#define USER_PIN2 "otherpin5678"
#define BURST_PROCS 4
#define BURST_KEYS  10

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-72s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_RV (*C_Initialize)(void*);
static CK_RV (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
static CK_RV (*C_GetTokenInfo)(CK_SLOT_ID,void*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
static CK_RV (*C_CloseSession)(CK_SESSION_HANDLE);
static CK_RV (*C_Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
static CK_RV (*C_SetPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);
static CK_RV (*C_DestroyObject)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE);
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_SetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_FindObjects)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE*,CK_ULONG,CK_ULONG*);
static CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);

static CK_BYTE T = 1, F = 0;
static char *self;

/* An AES-256 key, readable, whose value is its label repeated: a test can
 * tell one key from another by value. */
static void value_of(const char *label, CK_BYTE v[32]) {
    size_t n = strlen(label);
    for (size_t i = 0; i < 32; ++i) v[i] = (CK_BYTE)label[i % n];
}
static CK_RV make_key(CK_SESSION_HANDLE s, const char *label, CK_BYTE *token,
                      CK_OBJECT_HANDLE *h) {
    CK_ULONG cls = CKO_SECRET_KEY, kt = CKK_AES;
    CK_BYTE v[32];
    value_of(label, v);
    CK_ATTRIBUTE t[] = { {CKA_CLASS,&cls,sizeof cls}, {CKA_KEY_TYPE,&kt,sizeof kt},
        {CKA_TOKEN,token,1}, {CKA_PRIVATE,&T,1}, {CKA_SENSITIVE,&F,1},
        {CKA_EXTRACTABLE,&T,1}, {CKA_VALUE,v,sizeof v},
        {CKA_LABEL,(void*)label,strlen(label)} };
    return C_CreateObject(s, t, 8, h);
}
/* A public data object, which can be made without a login. */
static CK_RV make_data(CK_SESSION_HANDLE s, const char *label, CK_OBJECT_HANDLE *h) {
    CK_ULONG cls = CKO_DATA;
    CK_ATTRIBUTE t[] = { {CKA_CLASS,&cls,sizeof cls}, {CKA_TOKEN,&T,1},
        {CKA_PRIVATE,&F,1}, {CKA_VALUE,(void*)label,strlen(label)},
        {CKA_LABEL,(void*)label,strlen(label)} };
    return C_CreateObject(s, t, 5, h);
}
static int has_value(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, const char *label) {
    CK_BYTE v[64], want[32];
    CK_ATTRIBUTE a = { CKA_VALUE, v, sizeof v };
    value_of(label, want);
    return C_GetAttributeValue(s, h, &a, 1) == CKR_OK
        && a.ulValueLen == 32 && memcmp(v, want, 32) == 0;
}
static int has_label(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, const char *label) {
    char l[65];
    CK_ATTRIBUTE a = { CKA_LABEL, l, sizeof l };
    return C_GetAttributeValue(s, h, &a, 1) == CKR_OK
        && a.ulValueLen == strlen(label) && memcmp(l, label, strlen(label)) == 0;
}
/* How many objects carry `label` (every object when it is NULL), and the
 * first one's handle. -1 when the search fails. */
static long find(CK_SESSION_HANDLE s, const char *label, CK_OBJECT_HANDLE *first) {
    CK_ATTRIBUTE a = { CKA_LABEL, (void*)label, label ? strlen(label) : 0 };
    CK_OBJECT_HANDLE h[64] = {0};
    CK_ULONG n = 0;
    if (first) *first = 0;
    if (C_FindObjectsInit(s, &a, label ? 1 : 0) != CKR_OK) return -1;
    CK_RV rv = C_FindObjects(s, h, 64, &n);
    (void)C_FindObjectsFinal(s);
    if (rv != CKR_OK) return -1;
    if (first && n) *first = h[0];
    return (long)n;
}
static CK_RV rename_to(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, const char *label) {
    CK_ATTRIBUTE a = { CKA_LABEL, (void*)label, strlen(label) };
    return C_SetAttributeValue(s, h, &a, 1);
}
static CK_RV set_bool(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ULONG type, CK_BYTE v) {
    CK_ATTRIBUTE a = { type, &v, 1 };
    return C_SetAttributeValue(s, h, &a, 1);
}
static CK_RV usage_off(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ULONG usage) {
    return set_bool(s, h, usage, 0);
}
/* 8 for CKA_EXTRACTABLE, 4 for CKA_SENSITIVE, 2 for CKA_COPYABLE, 1 for
 * CKA_WRAP_WITH_TRUSTED. */
static int limits(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h) {
    CK_BYTE e = 9, n = 9, c = 9, w = 9;
    CK_ATTRIBUTE a[] = { {CKA_EXTRACTABLE,&e,1}, {CKA_SENSITIVE,&n,1},
                         {CKA_COPYABLE,&c,1}, {CKA_WRAP_WITH_TRUSTED,&w,1} };
    if (C_GetAttributeValue(s, h, a, 4) != CKR_OK) return -1;
    return 8 * e + 4 * n + 2 * c + w;
}
/* 4 for CKA_ENCRYPT, 2 for CKA_DECRYPT, 1 for CKA_WRAP. */
static int usages(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h) {
    CK_BYTE e = 9, d = 9, w = 9;
    CK_ATTRIBUTE a[] = { {CKA_ENCRYPT,&e,1}, {CKA_DECRYPT,&d,1}, {CKA_WRAP,&w,1} };
    if (C_GetAttributeValue(s, h, a, 3) != CKR_OK) return -1;
    return 4 * e + 2 * d + w;
}
static CK_RV login(CK_SESSION_HANDLE s, CK_ULONG role, const char *pin) {
    return C_Login(s, role, (CK_BYTE*)pin, strlen(pin));
}
static CK_FLAGS token_flags(void) {
    /* CK_TOKEN_INFO starts with 96 bytes of text, then the flags. */
    union { CK_ULONG align; CK_BYTE b[512]; } info;
    memset(&info, 0, sizeof info);
    if (C_GetTokenInfo(0, &info) != CKR_OK) return ~0UL;
    CK_FLAGS f;
    memcpy(&f, info.b + 96, sizeof f);
    return f;
}

/* --- The other process: `self child OP PIN [ARG [ARG]]` --------------------
 * 0 is success; `count` and `flags` answer 10 + n. */
static int child_run(int argc, char **argv) {
    const char *op = argv[2], *pin = argv[3];
    const char *a1 = argc > 4 ? argv[4] : "", *a2 = argc > 5 ? argv[5] : "";
    CK_SESSION_HANDLE s = 0;
    CK_OBJECT_HANDLE h = 0;
    if (C_Initialize(NULL)) return 2;
    if (strcmp(op, "reinit") == 0) {
        CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "second", 6);
        if (C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)) return 1;
        if (C_OpenSession(0, CKF_RW, NULL, NULL, &s)
            || login(s, 0, SO_PIN)
            || C_InitPIN(s, (CK_BYTE*)pin, strlen(pin))) return 1;
        (void)C_Logout(s);
        return login(s, 1, pin) == CKR_OK && make_key(s, "new-token", &T, &h) == CKR_OK
                   ? 0 : 1;
    }
    if (strcmp(op, "flags") == 0)
        return 10 + ((token_flags() & CKF_USER_PIN_COUNT_LOW) ? 1 : 0);
    if (C_OpenSession(0, CKF_RW, NULL, NULL, &s)) return 2;
    if (strcmp(op, "badpin") == 0)
        return login(s, 1, "wrongwrong") == CKR_PIN_INCORRECT ? 0 : 1;
    if (strcmp(op, "pub") == 0)
        return make_data(s, a1, &h) == CKR_OK ? 0 : 1;
    if (strcmp(op, "delpub") == 0)
        return find(s, a1, &h) == 1 && C_DestroyObject(s, h) == CKR_OK ? 0 : 1;
    if (strcmp(op, "countpub") == 0) {
        long n = find(s, a1, NULL);
        return n < 0 ? 3 : 10 + (int)n;
    }

    if (login(s, 1, pin) != CKR_OK) return 4;
    int r = 9;
    if (strcmp(op, "login") == 0) {
        r = 0;
    } else if (strcmp(op, "add") == 0) {
        r = make_key(s, a1, &T, &h) == CKR_OK ? 0 : 1;
    } else if (strcmp(op, "del") == 0) {
        r = find(s, a1, &h) == 1 && C_DestroyObject(s, h) == CKR_OK ? 0 : 1;
    } else if (strcmp(op, "ren") == 0) {
        r = find(s, a1, &h) == 1 && rename_to(s, h, a2) == CKR_OK ? 0 : 1;
    } else if (strcmp(op, "noenc") == 0) {
        r = find(s, a1, &h) == 1 && usage_off(s, h, CKA_ENCRYPT) == CKR_OK ? 0 : 1;
    } else if (strcmp(op, "limit") == 0) {
        r = find(s, a1, &h) == 1 && set_bool(s, h, CKA_EXTRACTABLE, 0) == CKR_OK
            && set_bool(s, h, CKA_COPYABLE, 0) == CKR_OK ? 0 : 1;
    } else if (strcmp(op, "limits") == 0) {
        r = find(s, a1, &h) == 1 ? 10 + limits(s, h) : 3;
    } else if (strcmp(op, "usages") == 0) {
        r = find(s, a1, &h) == 1 ? 10 + usages(s, h) : 3;
    } else if (strcmp(op, "pin") == 0) {
        r = C_SetPIN(s, (CK_BYTE*)pin, strlen(pin), (CK_BYTE*)a1, strlen(a1)) == CKR_OK
                ? 0 : 1;
    } else if (strcmp(op, "count") == 0) {
        long n = find(s, *a1 ? a1 : NULL, &h);
        /* A key found must also be the key it says it is. */
        r = n < 0 ? 3 : n == 1 && *a1 && !has_value(s, h, a1) ? 5 : 10 + (int)n;
    } else if (strcmp(op, "burst") == 0) {
        /* Ready, then wait for the parent to close the other end. */
        int rdy = atoi(a1), go = atoi(a2);
        char c = 'r', label[32];
        if (write(rdy, &c, 1) != 1) return 6;
        (void)close(rdy);
        while (read(go, &c, 1) > 0) { }
        r = 0;
        for (int i = 0; i < BURST_KEYS; ++i) {
            snprintf(label, sizeof label, "burst-%ld-%d", (long)getpid(), i);
            if (make_key(s, label, &T, &h) != CKR_OK) r = 1;
        }
    }
    (void)C_Logout(s);
    (void)C_CloseSession(s);
    (void)C_Finalize(NULL);
    return r;
}

/* `close_fd`, when not negative, is closed in the child before the exec. */
static pid_t start(const char *op, const char *pin, const char *a1, const char *a2,
                   int close_fd) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        if (close_fd >= 0) (void)close(close_fd);
        char *const av[] = { self, (char*)"child", (char*)op, (char*)pin,
                             (char*)a1, (char*)a2, NULL };
        execv("/proc/self/exe", av);
        _exit(99);
    }
    return pid;
}
static int finish(pid_t pid) {
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}
static int other(const char *op, const char *pin, const char *a1, const char *a2) {
    return finish(start(op, pin, a1, a2, -1));
}
/* What a third process, reading the file afresh, finds under `label`. */
static int on_disk(const char *pin, const char *label) {
    return other("count", pin, label, "") - 10;
}

int main(int argc, char **argv)
{
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_GetTokenInfo);
    SYM(C_OpenSession); SYM(C_CloseSession); SYM(C_Login); SYM(C_Logout);
    SYM(C_InitPIN); SYM(C_SetPIN); SYM(C_CreateObject); SYM(C_DestroyObject);
    SYM(C_GetAttributeValue); SYM(C_SetAttributeValue);
    SYM(C_FindObjectsInit); SYM(C_FindObjects); SYM(C_FindObjectsFinal);
    self = argv[0];
    if (argc > 3 && strcmp(argv[1], "child") == 0) return child_run(argc, argv);

    printf("Several processes on one token\n\n");
    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "first", 5);
    CK_SESSION_HANDLE s = 0;
    CK_OBJECT_HANDLE h = 0, hvictim = 0, hname = 0, hmine = 0, hs = 0, hb = 0;
    if (C_Initialize(NULL)
        || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || login(s, 0, SO_PIN)
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)
        || login(s, 1, USER_PIN)
        || make_key(s, "victim", &T, &hvictim)
        || make_key(s, "old-name", &T, &hname)) {
        fprintf(stderr, "cannot set up the token\n"); return 2;
    }

    /* (A) and (S): the session object is made first, so that the other
     * process's key is given the number this process gave it. */
    ok(make_key(s, "session", &F, &hs) == CKR_OK, "(S) a session key is made here");
    ok(other("add", USER_PIN, "theirs", "") == 0, "(A) the other process makes a key");
    ok(find(s, "theirs", &hb) == 1 && has_value(s, hb, "theirs"),
       "(A) a search here finds it");
    ok(make_key(s, "mine", &T, &hmine) == CKR_OK, "(A) a key is made here");
    ok(on_disk(USER_PIN, "theirs") == 1, "(A) the other process's key is still in the token");
    ok(on_disk(USER_PIN, "mine") == 1, "(A) and so is ours");
    ok(has_value(s, hs, "session") && has_value(s, hmine, "mine")
       && has_value(s, hvictim, "victim") && has_value(s, hname, "old-name"),
       "(S) every handle here still gives its own key");
    ok(hs != hb && hs != hmine && hb != hmine, "(S) the handles are distinct");

    /* (D) */
    ok(other("del", USER_PIN, "victim", "") == 0, "(D) the other process destroys a key");
    ok(make_key(s, "after-del", &T, &h) == CKR_OK, "(D) a key is made here");
    ok(on_disk(USER_PIN, "victim") == 0, "(D) the destroyed key has not come back");
    ok(C_DestroyObject(s, hvictim) == CKR_OBJECT_HANDLE_INVALID,
       "(D) its handle here is no longer valid");

    /* (R) */
    ok(other("ren", USER_PIN, "old-name", "new-name") == 0,
       "(R) the other process renames a key");
    ok(make_key(s, "after-ren", &T, &h) == CKR_OK, "(R) a key is made here");
    ok(on_disk(USER_PIN, "old-name") == 0, "(R) the old name has not come back");
    ok(has_label(s, hname, "new-name") && has_value(s, hname, "old-name"),
       "(R) the handle here gives the same key under its new name");

    /* (U): nothing here reads the file again between the two. */
    ok(other("usages", USER_PIN, "new-name", "") == 10 + 7,
       "(U) a key encrypts, decrypts and wraps");
    ok(other("noenc", USER_PIN, "new-name", "") == 0,
       "(U) the other process takes CKA_ENCRYPT from it");
    ok(usage_off(s, hname, CKA_DECRYPT) == CKR_OK, "(U) CKA_DECRYPT is taken here");
    ok(other("usages", USER_PIN, "new-name", "") == 10 + 1,
       "(U) both are gone, CKA_WRAP is left");

    /* (E): one key for each byte, since the first change here reads the file
     * again and the second would no longer start from an old copy. */
    {
        CK_OBJECT_HANDLE h1 = 0, h2 = 0;
        ok(make_key(s, "limit-1", &T, &h1) == CKR_OK && make_key(s, "limit-2", &T, &h2) == CKR_OK
           && other("limits", USER_PIN, "limit-1", "") == 10 + 8 + 2,
           "(E) two keys, extractable and copyable");
        ok(other("limit", USER_PIN, "limit-1", "") == 0,
           "(E) the other process makes the first neither");
        ok(set_bool(s, h1, CKA_SENSITIVE, 1) == CKR_OK, "(E) CKA_SENSITIVE is set on it here");
        ok(other("limits", USER_PIN, "limit-1", "") == 10 + 4,
           "(E) it is still neither extractable nor copyable");
        ok(other("limit", USER_PIN, "limit-2", "") == 0,
           "(E) the other process does the same to the second");
        ok(set_bool(s, h2, CKA_WRAP_WITH_TRUSTED, 1) == CKR_OK,
           "(E) CKA_WRAP_WITH_TRUSTED is set on it here");
        ok(other("limits", USER_PIN, "limit-2", "") == 10 + 1,
           "(E) it is still neither extractable nor copyable");
    }

    /* (F) */
    ok(other("badpin", USER_PIN, "", "") == 0, "(F) the other process presents a wrong PIN");
    ok(make_key(s, "after-bad", &T, &h) == CKR_OK, "(F) a key is made here");
    ok(other("flags", USER_PIN, "", "") == 11, "(F) the failed attempt is still counted");

    /* (P) */
    ok(other("pin", USER_PIN, USER_PIN2, "") == 0, "(P) the other process changes the PIN");
    ok(make_key(s, "after-pin", &T, &h) == CKR_OK, "(P) a key is made here");
    ok(other("login", USER_PIN2, "", "") == 0, "(P) the new PIN opens the token");
    ok(other("login", USER_PIN, "", "") == 4, "(P) the old one does not");

    /* (B) */
    {
        int rdy[2], go[2], good = 1;
        pid_t p[BURST_PROCS];
        char a1[16], a2[16], c;
        long before = find(s, NULL, NULL);
        if (pipe(rdy) || pipe(go)) { fprintf(stderr, "pipe\n"); return 2; }
        snprintf(a1, sizeof a1, "%d", rdy[1]);
        snprintf(a2, sizeof a2, "%d", go[0]);
        for (int i = 0; i < BURST_PROCS; ++i) p[i] = start("burst", USER_PIN2, a1, a2, go[1]);
        (void)close(rdy[1]);
        for (int i = 0; i < BURST_PROCS; ++i)
            if (read(rdy[0], &c, 1) != 1) good = 0;
        (void)close(go[1]);
        for (int i = 0; i < BURST_PROCS; ++i) if (finish(p[i]) != 0) good = 0;
        (void)close(rdy[0]); (void)close(go[0]);
        ok(good, "(B) four processes at once make ten keys each");
        /* This process's session key is not in the file. */
        ok(before > 0 && on_disk(USER_PIN2, "") == before - 1 + BURST_PROCS * BURST_KEYS,
           "(B) forty more keys are in the token");
        ok(find(s, NULL, NULL) == before + BURST_PROCS * BURST_KEYS,
           "(B) and a search here finds them");
    }

    /* (N) */
    (void)C_Logout(s);
    ok(make_data(s, "pub-1", &h) == CKR_OK && make_data(s, "pub-2", &hb) == CKR_OK,
       "(N) logged out, two public objects are made here");
    ok(other("delpub", USER_PIN2, "pub-1", "") == 0 && other("pub", USER_PIN2, "pub-3", "") == 0,
       "(N) the other process, not logged in, destroys one and makes one");
    ok(make_data(s, "pub-4", &h) == CKR_OK, "(N) one more is made here");
    ok(other("countpub", USER_PIN2, "pub-1", "") == 10, "(N) the destroyed one has not come back");
    ok(other("countpub", USER_PIN2, "pub-2", "") == 11
       && other("countpub", USER_PIN2, "pub-3", "") == 11
       && other("countpub", USER_PIN2, "pub-4", "") == 11, "(N) the other three are there");
    ok(login(s, 1, USER_PIN2) == CKR_OK && find(s, "pub-1", NULL) == 0
       && find(s, "pub-2", NULL) == 1 && find(s, "pub-3", NULL) == 1
       && find(s, "pub-4", NULL) == 1, "(N) after a login here too, each once");

    /* (T) */
    ok(other("reinit", USER_PIN, "", "") == 0,
       "(T) the other process re-initializes the token and makes a key");
    ok(make_key(s, "stale", &T, &h) == CKR_USER_NOT_LOGGED_IN,
       "(T) this one is no longer logged in");
    ok(on_disk(USER_PIN, "new-token") == 1, "(T) the new token and its key are intact");
    ok(on_disk(USER_PIN, "") == 1, "(T) nothing of the old token is in it");
    ok(login(s, 1, USER_PIN) == CKR_OK && find(s, "new-token", NULL) == 1,
       "(T) a login here opens the new token");

    (void)C_Logout(s);
    (void)C_CloseSession(s);
    (void)C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
