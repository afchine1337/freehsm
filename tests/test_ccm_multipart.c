/* ===========================================================================
 * Copyright 2027 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_ccm_multipart.c --- AES-CCM in parts.
 *
 * PKCS#11 v3.2 §6.13.4 lets C_EncryptUpdate and C_DecryptUpdate carry an
 * AES-CCM message. Both answered CKR_MECHANISM_INVALID, while the module
 * lists the mechanism and C_Encrypt does it. Found by pkcs11-check.
 *
 * The cases:
 *   (1) examples 1 to 3 of SP 800-38C, encrypted and decrypted, in one part
 *       and byte by byte; and in a single call;
 *   (2) 5000 bytes in parts of several sizes, against C_Encrypt;
 *   (3) the Updates give nothing, the Final gives everything;
 *   (4) an empty message: no Update, and an Update of no bytes;
 *   (5) a changed MAC, ciphertext byte or AAD: CKR_ENCRYPTED_DATA_INVALID,
 *       and no plaintext in the buffer;
 *   (6) too few bytes, at the Final; too many, at the Update; the operation
 *       is over;
 *   (7) length queries and CKR_BUFFER_TOO_SMALL keep the operation;
 *   (8) a ulDataLen past the limit is refused at the first part;
 *   (9) C_Encrypt does not read ulDataLen, and does not finish an operation
 *       that has taken a part;
 *  (10) in place: the output buffer is the input buffer;
 *  (11) an abandoned operation leaves nothing to the next one.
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
typedef struct { CK_ULONG ulDataLen; CK_BYTE *pNonce; CK_ULONG ulNonceLen;
                 CK_BYTE *pAAD; CK_ULONG ulAADLen, ulMACLen; } CK_CCM_PARAMS;

#define CKR_OK                        0x000UL
#define CKR_DATA_LEN_RANGE            0x021UL
#define CKR_ENCRYPTED_DATA_INVALID    0x040UL
#define CKR_ENCRYPTED_DATA_LEN_RANGE  0x041UL
#define CKR_OPERATION_NOT_INITIALIZED 0x091UL
#define CKR_BUFFER_TOO_SMALL          0x150UL
#define CKF_RW                        6UL
#define CKU_SO                        0UL
#define CKU_USER                      1UL
#define CKO_SECRET_KEY                4UL
#define CKK_AES                       0x1FUL
#define CKA_CLASS                     0x000UL
#define CKA_TOKEN                     0x001UL
#define CKA_VALUE                     0x011UL
#define CKA_KEY_TYPE                  0x100UL
#define CKA_ENCRYPT                   0x104UL
#define CKA_DECRYPT                   0x105UL
#define CKM_AES_CCM                   0x1088UL

/* Test PINs, for a token this program makes in a throwaway directory. */
#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static CK_RV (*C_Initialize)(void*), (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID, CK_BYTE*, CK_ULONG, CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
static CK_RV (*C_CloseSession)(CK_SESSION_HANDLE);
static CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
typedef CK_RV (*init_fn)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
typedef CK_RV (*data_fn)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG*);
typedef CK_RV (*final_fn)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG*);
static init_fn  C_EncryptInit, C_DecryptInit;
static data_fn  C_Encrypt, C_Decrypt, C_EncryptUpdate, C_DecryptUpdate;
static final_fn C_EncryptFinal, C_DecryptFinal;

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

#define BIG 5000
static CK_SESSION_HANDLE s;
static CK_OBJECT_HANDLE key;
static CK_BYTE nonce[13], aad[32], pt[BIG], ct[BIG + 16], ref[BIG + 16], out[BIG + 64];

static CK_CCM_PARAMS params(CK_ULONG len, CK_ULONG nl, CK_ULONG al, CK_ULONG ml) {
    CK_CCM_PARAMS p = { len, nonce, nl, al ? aad : NULL, al, ml };
    return p;
}

static CK_RV start(int enc, CK_CCM_PARAMS *p) {
    CK_MECHANISM m = { CKM_AES_CCM, p, sizeof *p };
    return enc ? C_EncryptInit(s, &m, key) : C_DecryptInit(s, &m, key);
}

static CK_RV whole(int enc, CK_CCM_PARAMS *p, CK_BYTE *in, CK_ULONG n,
                   CK_BYTE *o, CK_ULONG *ol) {
    CK_RV rv = start(enc, p);
    return rv != CKR_OK ? rv : enc ? C_Encrypt(s, in, n, o, ol) : C_Decrypt(s, in, n, o, ol);
}

/* in[0..n) in parts of `chunk` bytes into out. Returns the rv of the first
 * call that fails, or of the Final; *early is what the Updates gave, *got what
 * the Final gave. */
static CK_RV parts(int enc, CK_CCM_PARAMS *p, CK_BYTE *in, CK_ULONG n, CK_ULONG chunk,
                   CK_ULONG *early, CK_ULONG *got) {
    CK_RV rv = start(enc, p);
    *early = *got = 0;
    memset(out, 0xEE, sizeof out);
    if (rv != CKR_OK) return rv;
    for (CK_ULONG off = 0; off < n; off += chunk) {
        CK_ULONG k = n - off < chunk ? n - off : chunk, ol = sizeof out;
        rv = enc ? C_EncryptUpdate(s, in + off, k, out, &ol)
                 : C_DecryptUpdate(s, in + off, k, out, &ol);
        if (rv != CKR_OK) return rv;
        *early += ol;
    }
    CK_ULONG fl = sizeof out;
    rv = enc ? C_EncryptFinal(s, out, &fl) : C_DecryptFinal(s, out, &fl);
    if (rv == CKR_OK) *got = fl;
    return rv;
}

/* 1 when in[0..n) gives want[0..wl), all of it from the Final. */
static int gives(int enc, CK_CCM_PARAMS *p, CK_BYTE *in, CK_ULONG n, CK_ULONG chunk,
                 const CK_BYTE *want, CK_ULONG wl) {
    CK_ULONG early, got;
    return parts(enc, p, in, n, chunk, &early, &got) == CKR_OK
        && early == 0 && got == wl && !memcmp(out, want, wl) && out[wl] == 0xEE;
}

static CK_OBJECT_HANDLE import(CK_BYTE *v, CK_ULONG n) {
    CK_ULONG cls = CKO_SECRET_KEY, kt = CKK_AES;
    CK_BYTE yes = 1, no = 0;
    CK_ATTRIBUTE t[] = { { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &kt, sizeof kt },
                         { CKA_VALUE, v, n }, { CKA_TOKEN, &no, 1 },
                         { CKA_ENCRYPT, &yes, 1 }, { CKA_DECRYPT, &yes, 1 } };
    CK_OBJECT_HANDLE h = 0;
    return C_CreateObject(s, t, 6, &h) == CKR_OK ? h : 0;
}

/* SP 800-38C, appendix C: key 40..4f, nonce 10.., AAD 00.., payload 20.. */
static const struct { CK_ULONG nl, al, pl, ml; CK_BYTE c[32]; } ex[3] = {
    { 7, 8, 4, 4, { 0x71,0x62,0x01,0x5b, 0x4d,0xac,0x25,0x5d } },
    { 8, 16, 16, 6, { 0xd2,0xa1,0xf0,0xe0,0x51,0xea,0x5f,0x62,
                      0x08,0x1a,0x77,0x92,0x07,0x3d,0x59,0x3d,
                      0x1f,0xc6,0x4f,0xbf,0xac,0xcd } },
    { 12, 20, 24, 8, { 0xe3,0xb2,0x01,0xa9,0xf5,0xb7,0x1a,0x7a,
                       0x9b,0x1c,0xea,0xec,0xcd,0x97,0xe7,0x0b,
                       0x61,0x76,0xaa,0xd9,0xa4,0x42,0x8a,0xa5,
                       0x48,0x43,0x92,0xfb,0xc1,0xb0,0x99,0x51 } },
};

int main(void)
{
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib,#n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_CloseSession); SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_CreateObject);
    SYM(C_EncryptInit); SYM(C_Encrypt); SYM(C_EncryptUpdate); SYM(C_EncryptFinal);
    SYM(C_DecryptInit); SYM(C_Decrypt); SYM(C_DecryptUpdate); SYM(C_DecryptFinal);

    printf("AES-CCM in parts\n\n");

    CK_BYTE label[32]; memset(label,' ',32); memcpy(label,"ccmparts",8);
    if (C_Initialize(NULL)) { fprintf(stderr,"C_Initialize\n"); return 2; }
    if (C_InitToken(0,(CK_BYTE*)SO_PIN,strlen(SO_PIN),label)) { fprintf(stderr,"C_InitToken\n"); return 2; }
    if (C_OpenSession(0,CKF_RW,NULL,NULL,&s)) { fprintf(stderr,"C_OpenSession\n"); return 2; }
    if (C_Login(s,CKU_SO,(CK_BYTE*)SO_PIN,strlen(SO_PIN))) { fprintf(stderr,"SO\n"); return 2; }
    if (C_InitPIN(s,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) { fprintf(stderr,"C_InitPIN\n"); return 2; }
    (void)C_Logout(s);
    if (C_Login(s,CKU_USER,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) { fprintf(stderr,"USER\n"); return 2; }

    CK_BYTE kv[32];
    for (int i = 0; i < 32; i++) { kv[i] = (CK_BYTE)(0x40 + i); aad[i] = (CK_BYTE)i; }
    for (int i = 0; i < 13; i++) nonce[i] = (CK_BYTE)(0x10 + i);
    for (int i = 0; i < BIG; i++) pt[i] = (CK_BYTE)(0x20 + i);
    CK_ULONG early, got, n;

    /* (1) The published examples, AES-128. */
    key = import(kv, 16);
    if (!key) { fprintf(stderr,"C_CreateObject\n"); return 2; }
    for (int i = 0; i < 3; i++) {
        CK_CCM_PARAMS p = params(ex[i].pl, ex[i].nl, ex[i].al, ex[i].ml);
        const CK_ULONG cl = ex[i].pl + ex[i].ml;
        char what[80];
        memcpy(ct, ex[i].c, cl);
        n = sizeof out;
        snprintf(what, sizeof what, "(1) SP 800-38C example %d, C_Encrypt and C_Decrypt", i + 1);
        int e = whole(1, &p, pt, ex[i].pl, out, &n) == CKR_OK && n == cl && !memcmp(out, ct, cl);
        n = sizeof out;
        ok(e && whole(0, &p, ct, cl, out, &n) == CKR_OK && n == ex[i].pl
           && !memcmp(out, pt, n), what);
        snprintf(what, sizeof what, "(1) example %d encrypted, in one part and byte by byte", i + 1);
        ok(gives(1, &p, pt, ex[i].pl, ex[i].pl, ct, cl)
           && gives(1, &p, pt, ex[i].pl, 1, ct, cl), what);
        snprintf(what, sizeof what, "(1) example %d decrypted, in one part and byte by byte", i + 1);
        ok(gives(0, &p, ct, cl, cl, pt, ex[i].pl)
           && gives(0, &p, ct, cl, 1, pt, ex[i].pl), what);
    }

    /* (2) 5000 bytes, AES-256. Past 4096 the kept parts are reallocated. */
    key = import(kv, 32);
    if (!key) { fprintf(stderr,"C_CreateObject\n"); return 2; }
    CK_CCM_PARAMS b = params(BIG, 12, 20, 16);
    n = sizeof ref;
    ok(whole(1, &b, pt, BIG, ref, &n) == CKR_OK && n == BIG + 16, "(2) 5000 bytes by C_Encrypt");
    static const CK_ULONG sizes[] = { 7, 16, 4095, 4096, 4999 };
    int enc_ok = 1, dec_ok = 1;
    for (size_t i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        enc_ok &= gives(1, &b, pt, BIG, sizes[i], ref, BIG + 16);
        dec_ok &= gives(0, &b, ref, BIG + 16, sizes[i], pt, BIG);
    }
    ok(enc_ok, "(2)(3) the same in parts of 7, 16, 4095, 4096 and 4999");
    ok(dec_ok, "(2)(3) decrypted in the same parts, all from the Final");

    /* (4) The empty message. */
    CK_CCM_PARAMS z = params(0, 12, 20, 16);
    CK_BYTE mac[16];
    n = sizeof mac;
    ok(whole(1, &z, pt, 0, mac, &n) == CKR_OK && n == 16, "(4) C_Encrypt of no data: a MAC");
    ok(gives(1, &z, pt, 0, 1, mac, 16), "(4) C_EncryptFinal alone gives the same MAC");
    { CK_ULONG u = 5, f = sizeof out;
      CK_RV r0 = start(1, &z), r1 = C_EncryptUpdate(s, NULL, 0, out, &u),
            r2 = C_EncryptFinal(s, out, &f);
      ok(r0 == CKR_OK && r1 == CKR_OK && u == 0 && r2 == CKR_OK && f == 16
         && !memcmp(out, mac, 16), "(4) and so does an Update of no bytes, then the Final"); }
    ok(gives(0, &z, mac, 16, 16, pt, 0), "(4) the MAC alone decrypts to nothing");
    mac[0] ^= 1;
    ok(parts(0, &z, mac, 16, 16, &early, &got) == CKR_ENCRYPTED_DATA_INVALID,
       "(4) a changed MAC of no data: CKR_ENCRYPTED_DATA_INVALID");
    ok(parts(0, &z, mac, 0, 1, &early, &got) == CKR_ENCRYPTED_DATA_LEN_RANGE,
       "(4) no bytes, not even a MAC: CKR_ENCRYPTED_DATA_LEN_RANGE");

    /* (5) Changed bytes. The plaintext starts 20 21 22 23. */
    CK_CCM_PARAMS p = params(40, 12, 20, 16);
    n = sizeof ct;
    if (whole(1, &p, pt, 40, ct, &n) != CKR_OK || n != 56) { fprintf(stderr,"C_Encrypt\n"); return 2; }
    static const int at[] = { 55, 0 };
    for (int i = 0; i < 2; i++) {
        ct[at[i]] ^= 1;
        CK_RV rv = parts(0, &p, ct, 56, 13, &early, &got);
        int clean = 1;
        for (int j = 0; j + 4 <= 40; j++) if (!memcmp(out + j, pt + j, 4)) clean = 0;
        ok(rv == CKR_ENCRYPTED_DATA_INVALID && early == 0 && clean,
           i ? "(5) a changed ciphertext byte: refused, no plaintext out"
             : "(5) a changed MAC: refused, no plaintext out");
        ct[at[i]] ^= 1;
    }
    aad[3] ^= 1;
    ok(parts(0, &p, ct, 56, 13, &early, &got) == CKR_ENCRYPTED_DATA_INVALID,
       "(5) changed additional data: CKR_ENCRYPTED_DATA_INVALID");
    aad[3] ^= 1;
    ok(gives(0, &p, ct, 56, 13, pt, 40), "(5) and the unchanged bytes still decrypt");

    /* (6) Lengths that are not ulDataLen. */
    n = sizeof out;
    ok(parts(1, &p, pt, 39, 13, &early, &got) == CKR_DATA_LEN_RANGE
       && C_EncryptFinal(s, out, &n) == CKR_OPERATION_NOT_INITIALIZED,
       "(6) 39 bytes for 40: CKR_DATA_LEN_RANGE, operation over");
    n = sizeof out;
    { CK_ULONG u = sizeof out;
      CK_RV r0 = start(1, &p), r1 = C_EncryptUpdate(s, pt, 30, out, &u);
      u = sizeof out;
      CK_RV r2 = C_EncryptUpdate(s, pt, 11, out, &u);
      ok(r0 == CKR_OK && r1 == CKR_OK && r2 == CKR_DATA_LEN_RANGE
         && C_EncryptFinal(s, out, &n) == CKR_OPERATION_NOT_INITIALIZED,
         "(6) 41 bytes for 40: CKR_DATA_LEN_RANGE at the Update"); }
    ok(parts(0, &p, ct, 55, 11, &early, &got) == CKR_ENCRYPTED_DATA_LEN_RANGE,
       "(6) 55 bytes of ciphertext for 56: CKR_ENCRYPTED_DATA_LEN_RANGE");
    { CK_ULONG u = sizeof out;
      n = sizeof out;
      CK_RV r0 = start(0, &p), r1 = C_DecryptUpdate(s, ref, 57, out, &u);
      ok(r0 == CKR_OK && r1 == CKR_ENCRYPTED_DATA_LEN_RANGE
         && C_DecryptFinal(s, out, &n) == CKR_OPERATION_NOT_INITIALIZED,
         "(6) 57 bytes for 56: CKR_ENCRYPTED_DATA_LEN_RANGE at the Update"); }

    /* (7) Length queries, and a buffer too small. */
    for (int enc = 1; enc >= 0; enc--) {
        data_fn  up = enc ? C_EncryptUpdate : C_DecryptUpdate;
        final_fn fi = enc ? C_EncryptFinal : C_DecryptFinal;
        CK_BYTE *in = enc ? pt : ct, *want = enc ? ct : pt;
        CK_ULONG il = enc ? 40 : 56, wl = enc ? 56 : 40;
        CK_ULONG q = 99, u = 0, f = 99, sm = wl - 1, full = wl;
        CK_RV r0 = start(enc, &p), r1 = up(s, in, il, NULL, &q), r2 = up(s, in, il, out, &u),
              r3 = fi(s, NULL, &f), r4 = fi(s, out, &sm), r5 = fi(s, out, &full);
        ok(r0 == CKR_OK && r1 == CKR_OK && q == 0 && r2 == CKR_OK && u == 0,
           enc ? "(7) encryption: the Update's length query is 0 and takes nothing"
               : "(7) decryption: the Update's length query is 0 and takes nothing");
        ok(r3 == CKR_OK && f == wl && r4 == CKR_BUFFER_TOO_SMALL && sm == wl
           && r5 == CKR_OK && full == wl && !memcmp(out, want, wl),
           enc ? "(7) encryption: the Final's query, one byte short, then the data"
               : "(7) decryption: the Final's query, one byte short, then the data");
    }

    /* (8) Past the limit of 16 MiB, and a length that would wrap. */
    { CK_CCM_PARAMS h = params(16UL * 1024 * 1024 + 1, 7, 0, 16);
      int all = 1;
      for (int i = 0; i < 2; i++) {
          CK_ULONG u = sizeof out;
          all &= start(1, &h) == CKR_OK && C_EncryptUpdate(s, pt, 16, out, &u) == CKR_DATA_LEN_RANGE;
          u = sizeof out;
          all &= start(0, &h) == CKR_OK
              && C_DecryptUpdate(s, pt, 16, out, &u) == CKR_ENCRYPTED_DATA_LEN_RANGE;
          h.ulDataLen = ~0UL - 3;
      }
      ok(all, "(8) ulDataLen past 16 MiB: refused at the first part"); }

    /* (9) The single call. */
    { CK_CCM_PARAMS w = p; w.ulDataLen = 7;
      n = sizeof out;
      ok(whole(1, &w, pt, 40, out, &n) == CKR_OK && n == 56 && !memcmp(out, ct, 56),
         "(9) C_Encrypt takes the length of its input, not ulDataLen");
      CK_ULONG u = sizeof out; n = sizeof out;
      CK_RV r0 = start(1, &p), r1 = C_EncryptUpdate(s, pt, 10, out, &u);
      ok(r0 == CKR_OK && r1 == CKR_OK && C_Encrypt(s, pt + 10, 30, out, &n) != CKR_OK,
         "(9) C_Encrypt does not finish an operation that took a part"); }

    /* (10) In place. */
    { CK_BYTE buf[56];
      memcpy(buf, pt, 40);
      CK_ULONG a = 20, c = 20, f = sizeof buf;
      CK_RV r0 = start(1, &p), r1 = C_EncryptUpdate(s, buf, 20, buf, &a),
            r2 = C_EncryptUpdate(s, buf + 20, 20, buf + 20, &c), r3 = C_EncryptFinal(s, buf, &f);
      int e = r0 == CKR_OK && r1 == CKR_OK && r2 == CKR_OK && r3 == CKR_OK
           && f == 56 && !memcmp(buf, ct, 56);
      a = c = f = sizeof buf;
      r0 = start(0, &p); r1 = C_DecryptUpdate(s, buf, 50, buf, &a);
      r2 = C_DecryptUpdate(s, buf + 50, 6, buf, &c); r3 = C_DecryptFinal(s, buf, &f);
      ok(e && r0 == CKR_OK && r1 == CKR_OK && r2 == CKR_OK && r3 == CKR_OK
         && f == 40 && !memcmp(buf, pt, 40), "(10) in place, both ways"); }

    /* (11) Closed in the middle; the next session may get the same handle. */
    { CK_SESSION_HANDLE keep = s, other = 0;
      CK_ULONG u = sizeof out;
      int e = C_OpenSession(0, CKF_RW, NULL, NULL, &other) == CKR_OK;
      s = other;
      e = e && start(1, &p) == CKR_OK && C_EncryptUpdate(s, pt, 25, out, &u) == CKR_OK
            && C_CloseSession(other) == CKR_OK
            && C_OpenSession(0, CKF_RW, NULL, NULL, &other) == CKR_OK;
      s = other;
      ok(e && gives(1, &p, pt, 40, 9, ct, 56), "(11) a session closed in the middle leaves nothing");
      (void)C_CloseSession(other);
      s = keep; }

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
