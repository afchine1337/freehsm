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
/* The usages of a key through C_SetAttributeValue (#82).
 *
 * CKA_ENCRYPT, CKA_DECRYPT, CKA_SIGN, CKA_VERIFY, CKA_WRAP, CKA_UNWRAP,
 * CKA_DERIVE, and CKA_ENCAPSULATE and CKA_DECAPSULATE of an ML-KEM key, were
 * CKR_ATTRIBUTE_TYPE_INVALID there, "no such attribute", though
 * C_GetAttributeValue read them.
 *
 *   (1) each of the seven goes TRUE to FALSE on a secret key and reads back;
 *   (2) the way back is CKR_ATTRIBUTE_READ_ONLY; the value it has is accepted;
 *   (3) the operation is then CKR_KEY_FUNCTION_NOT_PERMITTED;
 *   (4) a value of 4 bytes, or of none, is CKR_ATTRIBUTE_VALUE_INVALID;
 *   (5) a template refused for a later row changes nothing;
 *   (6) an EC key pair: its own usages change, those of the other half and
 *       of a data object are CKR_ATTRIBUTE_TYPE_INVALID;
 *   (7) an ML-KEM pair: CKA_ENCAPSULATE and CKA_DECAPSULATE likewise;
 *   (8) CKA_MODIFIABLE=FALSE still refuses;
 *   (9) a token key keeps the change after C_Finalize.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

#define CKR_OK                         0UL
#define CKR_ATTRIBUTE_READ_ONLY        0x10UL
#define CKR_ATTRIBUTE_TYPE_INVALID     0x12UL
#define CKR_ATTRIBUTE_VALUE_INVALID    0x13UL
#define CKR_ACTION_PROHIBITED          0x1BUL
#define CKR_KEY_FUNCTION_NOT_PERMITTED 0x68UL
#define CKF_RW           6UL
#define CKA_CLASS        0x000UL
#define CKA_TOKEN        0x001UL
#define CKA_LABEL        0x003UL
#define CKA_VALUE        0x011UL
#define CKA_ENCRYPT      0x104UL
#define CKA_DECRYPT      0x105UL
#define CKA_WRAP         0x106UL
#define CKA_UNWRAP       0x107UL
#define CKA_SIGN         0x108UL
#define CKA_VERIFY       0x10AUL
#define CKA_DERIVE       0x10CUL
#define CKA_VALUE_LEN    0x161UL
#define CKA_MODIFIABLE   0x170UL
#define CKA_EC_PARAMS    0x180UL
#define CKA_PARAMETER_SET 0x61DUL
#define CKA_ENCAPSULATE  0x633UL
#define CKA_DECAPSULATE  0x634UL
#define CKM_AES_KEY_GEN  0x1080UL
#define CKM_AES_CBC_PAD  0x1085UL
#define CKM_EC_KEY_PAIR_GEN     0x1040UL
#define CKM_ML_KEM_KEY_PAIR_GEN 0x0FUL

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
static CK_RV (*C_Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
static CK_RV (*C_GenerateKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);
static CK_RV (*C_GenerateKeyPair)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_ATTRIBUTE*,CK_ULONG,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*,CK_OBJECT_HANDLE*);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);
static CK_RV (*C_SetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_EncryptInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_FindObjects)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE*,CK_ULONG,CK_ULONG*);
static CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);

static CK_BYTE T = 1, F = 0;

static CK_RV set(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k, CK_ULONG type, CK_BYTE v) {
    CK_ATTRIBUTE a = { type, &v, 1 };
    return C_SetAttributeValue(s, k, &a, 1);
}
static int get(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k, CK_ULONG type) {
    CK_BYTE v = 0xFF;
    CK_ATTRIBUTE a = { type, &v, 1 };
    return C_GetAttributeValue(s, k, &a, 1) == CKR_OK ? v : -1;
}
/* TRUE to FALSE, and not back. */
static int one_way(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k, CK_ULONG type) {
    return get(s, k, type) == 1
        && set(s, k, type, 1) == CKR_OK && get(s, k, type) == 1
        && set(s, k, type, 0) == CKR_OK && get(s, k, type) == 0
        && set(s, k, type, 0) == CKR_OK
        && set(s, k, type, 1) == CKR_ATTRIBUTE_READ_ONLY && get(s, k, type) == 0;
}
static CK_RV aes(CK_SESSION_HANDLE s, CK_BYTE *token, CK_BYTE *modifiable, CK_OBJECT_HANDLE *k) {
    CK_ULONG len = 32;
    CK_ATTRIBUTE t[] = { {CKA_TOKEN,token,1}, {CKA_VALUE_LEN,&len,sizeof len},
        {CKA_LABEL,(void*)"usage",5}, {CKA_MODIFIABLE,modifiable,1},
        {CKA_ENCRYPT,&T,1}, {CKA_DECRYPT,&T,1}, {CKA_SIGN,&T,1}, {CKA_VERIFY,&T,1},
        {CKA_WRAP,&T,1}, {CKA_UNWRAP,&T,1}, {CKA_DERIVE,&T,1} };
    CK_MECHANISM m = { CKM_AES_KEY_GEN, NULL, 0 };
    return C_GenerateKey(s, &m, t, sizeof t / sizeof t[0], k);
}
static CK_RV enc_init(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k) {
    CK_BYTE iv[16] = {0};
    CK_MECHANISM m = { CKM_AES_CBC_PAD, iv, sizeof iv };
    return C_EncryptInit(s, &m, k);
}
static CK_RV login(CK_SESSION_HANDLE *s) {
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
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_GenerateKey);
    SYM(C_GenerateKeyPair); SYM(C_CreateObject); SYM(C_SetAttributeValue);
    SYM(C_GetAttributeValue); SYM(C_EncryptInit); SYM(C_FindObjectsInit);
    SYM(C_FindObjects); SYM(C_FindObjectsFinal);

    printf("The usages of a key: CK_TRUE to CK_FALSE, and not back\n\n");

    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "usage", 5);
    CK_SESSION_HANDLE s = 0;
    if (C_Initialize(NULL)
        || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)
        || C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "cannot set up the token\n"); return 2;
    }

    CK_OBJECT_HANDLE k = 0, k2 = 0, fixed = 0, tok = 0;
    if (aes(s, &F, &T, &k) || aes(s, &F, &T, &k2) || aes(s, &F, &F, &fixed)
        || aes(s, &T, &T, &tok)) {
        fprintf(stderr, "C_GenerateKey\n"); return 2;
    }

    static const struct { CK_ULONG type; const char *name; } u[] = {
        { CKA_DECRYPT, "CKA_DECRYPT" }, { CKA_SIGN, "CKA_SIGN" },
        { CKA_VERIFY, "CKA_VERIFY" }, { CKA_WRAP, "CKA_WRAP" },
        { CKA_UNWRAP, "CKA_UNWRAP" }, { CKA_DERIVE, "CKA_DERIVE" },
        { CKA_ENCRYPT, "CKA_ENCRYPT" } };
    char what[96];
    for (size_t i = 0; i < sizeof u / sizeof u[0]; ++i) {
        const int still = get(s, k, CKA_ENCRYPT) == 1;
        snprintf(what, sizeof what, "(1)(2) %s, the others untouched", u[i].name);
        ok(still && one_way(s, k, u[i].type), what);
    }

    /* (3) */
    ok(enc_init(s, k) == CKR_KEY_FUNCTION_NOT_PERMITTED,
       "(3) C_EncryptInit: CKR_KEY_FUNCTION_NOT_PERMITTED");

    /* (4) */
    { CK_BYTE four[4] = {0};
      CK_ATTRIBUTE a = { CKA_SIGN, four, 4 }, e = { CKA_SIGN, NULL, 0 };
      ok(C_SetAttributeValue(s, k2, &a, 1) == CKR_ATTRIBUTE_VALUE_INVALID
         && C_SetAttributeValue(s, k2, &e, 1) == CKR_ATTRIBUTE_VALUE_INVALID
         && get(s, k2, CKA_SIGN) == 1,
         "(4) 4 bytes, or none: CKR_ATTRIBUTE_VALUE_INVALID"); }

    /* (5) */
    { CK_ULONG cls = 4;
      CK_ATTRIBUTE a[] = { {CKA_SIGN,&F,1}, {CKA_CLASS,&cls,sizeof cls} };
      ok(C_SetAttributeValue(s, k2, a, 2) == CKR_ATTRIBUTE_READ_ONLY
         && get(s, k2, CKA_SIGN) == 1, "(5) a refused template changes nothing");
      CK_ATTRIBUTE b[] = { {CKA_SIGN,&F,1}, {CKA_SIGN,&T,1} };
      ok(C_SetAttributeValue(s, k2, b, 2) == CKR_ATTRIBUTE_READ_ONLY
         && get(s, k2, CKA_SIGN) == 1, "(5) nor FALSE and TRUE in one template"); }

    /* (6) */
    { static CK_BYTE p256[] = { 0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07 };
      CK_ATTRIBUTE pt[] = { {CKA_TOKEN,&F,1}, {CKA_EC_PARAMS,p256,sizeof p256}, {CKA_VERIFY,&T,1} };
      CK_ATTRIBUTE vt[] = { {CKA_TOKEN,&F,1}, {CKA_SIGN,&T,1}, {CKA_DERIVE,&T,1} };
      CK_MECHANISM m = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
      CK_OBJECT_HANDLE pub = 0, prv = 0, d = 0;
      ok(C_GenerateKeyPair(s, &m, pt, 3, vt, 3, &pub, &prv) == CKR_OK, "(6) an EC key pair");
      ok(one_way(s, prv, CKA_SIGN) && one_way(s, prv, CKA_DERIVE)
         && one_way(s, pub, CKA_VERIFY), "(6) its CKA_SIGN, CKA_DERIVE and CKA_VERIFY");
      ok(set(s, prv, CKA_DECRYPT, 1) == CKR_ATTRIBUTE_READ_ONLY,
         "(6) a usage its type cannot have: CKR_ATTRIBUTE_READ_ONLY");
      ok(set(s, prv, CKA_VERIFY, 0) == CKR_ATTRIBUTE_TYPE_INVALID
         && set(s, pub, CKA_SIGN, 0) == CKR_ATTRIBUTE_TYPE_INVALID
         && set(s, prv, CKA_DECAPSULATE, 0) == CKR_ATTRIBUTE_TYPE_INVALID,
         "(6) the other half's: CKR_ATTRIBUTE_TYPE_INVALID");
      CK_ULONG cls = 0;
      CK_ATTRIBUTE dt[] = { {CKA_CLASS,&cls,sizeof cls}, {CKA_TOKEN,&F,1}, {CKA_VALUE,(void*)"x",1} };
      ok(C_CreateObject(s, dt, 3, &d) == CKR_OK
         && set(s, d, CKA_SIGN, 0) == CKR_ATTRIBUTE_TYPE_INVALID,
         "(6) a data object has none: CKR_ATTRIBUTE_TYPE_INVALID"); }

    /* (7) */
    { CK_ULONG ps = 2;   /* CKP_ML_KEM_768 */
      CK_ATTRIBUTE pt[] = { {CKA_TOKEN,&F,1}, {CKA_PARAMETER_SET,&ps,sizeof ps} };
      CK_ATTRIBUTE vt[] = { {CKA_TOKEN,&F,1} };
      CK_MECHANISM m = { CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0 };
      CK_OBJECT_HANDLE pub = 0, prv = 0;
      ok(C_GenerateKeyPair(s, &m, pt, 2, vt, 1, &pub, &prv) == CKR_OK, "(7) an ML-KEM key pair");
      ok(one_way(s, pub, CKA_ENCAPSULATE) && one_way(s, prv, CKA_DECAPSULATE),
         "(7) its CKA_ENCAPSULATE and CKA_DECAPSULATE");
      ok(set(s, pub, CKA_DECAPSULATE, 0) == CKR_ATTRIBUTE_TYPE_INVALID
         && set(s, k2, CKA_ENCAPSULATE, 0) == CKR_ATTRIBUTE_TYPE_INVALID,
         "(7) on another key: CKR_ATTRIBUTE_TYPE_INVALID"); }

    /* (8) */
    ok(set(s, fixed, CKA_SIGN, 0) == CKR_ACTION_PROHIBITED && get(s, fixed, CKA_SIGN) == 1,
       "(8) CKA_MODIFIABLE=FALSE: CKR_ACTION_PROHIBITED");

    /* (9) */
    ok(set(s, tok, CKA_SIGN, 0) == CKR_OK, "(9) CKA_SIGN taken from a token key");
    { CK_ATTRIBUTE f[] = { {CKA_LABEL,(void*)"usage",5} };
      CK_OBJECT_HANDLE h = 0; CK_ULONG n = 0;
      ok(C_Finalize(NULL) == CKR_OK && C_Initialize(NULL) == CKR_OK && login(&s) == CKR_OK
         && C_FindObjectsInit(s, f, 1) == CKR_OK && C_FindObjects(s, &h, 1, &n) == CKR_OK
         && C_FindObjectsFinal(s) == CKR_OK && n == 1
         && get(s, h, CKA_SIGN) == 0 && get(s, h, CKA_ENCRYPT) == 1
         && enc_init(s, h) == CKR_OK,
         "(9) after C_Finalize it is still gone, and it encrypts"); }

    (void)C_Finalize(NULL);
    printf("\n%s: %d failure%s\n", fails ? "FAIL" : "PASS", fails, fails == 1 ? "" : "s");
    return fails ? 1 : 0;
}
