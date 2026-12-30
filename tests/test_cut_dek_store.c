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
/* A store saved under a DEK whose first 8 bytes were cleared is recovered.
 *
 * From 2.6.1 to 2.11.0, C_UnwrapKey refusing a damaged CKM_AES_KEY_WRAP_KWP
 * blob could clear the first 8 bytes of the DEK in memory, and the next change
 * saved the store under what was left: the PIN still opened the token, and
 * none of its objects could be read. The store is made here from the token
 * file and the documented format, so the test does not depend on the OpenSSL
 * it runs with.
 * ======================================================================== */
#include "fhsm_common.h"
#include "fhsm_crypto.h"
#include "fhsm_token.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define USER_PIN "userpin1234"
#define SO_PIN   "sopin1234"
#define CKO_SECRET_KEY_ 4u
#define CKK_AES_        0x1fu
#define TOK_HDR_SZ      317     /* docs/TOKEN_STORE_FORMAT.md */

static int g_fail = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) g_fail++;
}

static const uint8_t KEY[32] = { 0x11, 0x22, 0x33 };
static uint8_t file[65536], pt[65536], ct[65536];

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static size_t slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t n = fread(file, 1, sizeof file, f);
    fclose(f);
    return n;
}

/* The DEK, from the header and the user PIN. */
static int dek_of(uint8_t dek[32]) {
    uint8_t kek[32];
    size_t n = 32;
    const char *serial = (const char *)file + 72;
    return fhsm_pbkdf2(FHSM_HASH_SHA256, FHSM_SLICE(USER_PIN, strlen(USER_PIN)),
                       FHSM_SLICE(file + 216, 16), get32(file + 136), kek, 32) == FHSM_RV_OK
        && fhsm_aes_gcm_decrypt(FHSM_SLICE(kek, 32), FHSM_SLICE(file + 232, 12),
                                FHSM_SLICE(serial, strlen(serial)), FHSM_SLICE(file + 244, 32),
                                file + 276, dek, &n) == FHSM_RV_OK && n == 32;
}

/* Does the store in the file open with `key`? Leaves it in pt. */
static size_t opens(const uint8_t key[32]) {
    uint8_t *b = file + TOK_HDR_SZ;
    const char *serial = (const char *)file + 72;
    size_t cl = get32(b), n = cl;
    if (cl == 0 || cl > sizeof pt) return 0;
    return fhsm_aes_gcm_decrypt(FHSM_SLICE(key, 32), FHSM_SLICE(b + 4, 12),
                                FHSM_SLICE(serial, strlen(serial)), FHSM_SLICE(b + 16, cl),
                                b + 16 + cl, pt, &n) == FHSM_RV_OK ? n : 0;
}

/* Encrypt the store again under the DEK with its first `cut` bytes cleared,
 * or with one bit changed when `cut` is 0. */
static int resave(const char *path, size_t cut) {
    size_t total = slurp(path), n, cl;
    uint8_t dek[32], *b = file + TOK_HDR_SZ;
    const char *serial = (const char *)file + 72;
    if (total <= TOK_HDR_SZ + 32 || !dek_of(dek) || !(n = opens(dek))) return 0;
    if (cut) memset(dek, 0, cut); else dek[0] ^= 1;
    b[4] ^= 0x55;                                  /* another nonce */
    cl = n;
    if (fhsm_aes_gcm_encrypt(FHSM_SLICE(dek, 32), FHSM_SLICE(b + 4, 12),
                             FHSM_SLICE(serial, strlen(serial)), FHSM_SLICE(pt, n),
                             ct, &cl, b + 16 + n) != FHSM_RV_OK || cl != n) return 0;
    memcpy(b + 16, ct, n);
    FILE *f = fopen(path, "wb");
    if (!f) return 0;
    int good = fwrite(file, 1, total, f) == total;
    return fclose(f) == 0 && good;
}

static fhsm_token_t *open_login(const char *path) {
    fhsm_token_t *t = NULL;
    if (fhsm_token_load(path, &t) != FHSM_RV_OK || !t) return NULL;
    if (fhsm_token_login(t, FHSM_ROLE_USER, USER_PIN, strlen(USER_PIN)) == FHSM_RV_OK)
        return t;
    fhsm_token_close(t);
    return NULL;
}

/* The key "kept", with its value and its flags. */
static int has_key(fhsm_token_t *t) {
    uint32_t h[2] = { 0, 0 };
    size_t n = 0, vl = 0;
    const uint8_t *v = NULL;
    uint8_t fl = 0;
    return t && fhsm_token_object_find(t, NULL, "kept", h, 2, &n) == FHSM_RV_OK && n == 1
        && fhsm_token_object_get(t, h[0], &v, &vl, NULL, NULL) == FHSM_RV_OK
        && vl == sizeof KEY && memcmp(v, KEY, vl) == 0
        && fhsm_token_object_get_flags(t, h[0], &fl) == FHSM_RV_OK
        && (fl & (FHSM_OBJF_SENSITIVE | FHSM_OBJF_TRUSTED))
               == (FHSM_OBJF_SENSITIVE | FHSM_OBJF_TRUSTED);
}

/* stderr goes to a file from capture() to repaired(), which says whether a
 * login reported a store saved under a damaged DEK, and passes the rest on. */
static int saved_err = -1;
static FILE *err_file;
static char err_path[540];
static void capture(void) {
    fflush(stderr);
    err_file = fopen(err_path, "w+b");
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

static int setup(const char *path) {
    fhsm_token_t *t = NULL;
    uint32_t h = 0;
    unlink(path);
    if (fhsm_token_init(path, SO_PIN, "cutdek", &t) != FHSM_RV_OK || !t
        || fhsm_token_login(t, FHSM_ROLE_SO, SO_PIN, strlen(SO_PIN)) != FHSM_RV_OK
        || fhsm_token_init_user_pin(t, USER_PIN) != FHSM_RV_OK) return 0;
    fhsm_token_close(t);
    t = open_login(path);
    int r = t && fhsm_token_object_add(t, CKO_SECRET_KEY_, CKK_AES_, "kept", KEY, sizeof KEY,
                                       NULL, 0, FHSM_OBJF_SENSITIVE | FHSM_OBJF_TRUSTED,
                                       &h) == FHSM_RV_OK;
    fhsm_token_close(t);
    return r;
}

int main(void)
{
    const char *dir = getenv("FHSM_TOKENS_DIR");
    char path[512];
    uint8_t dek[32];
    uint32_t h = 0;
    snprintf(path, sizeof path, "%s/cutdek.tok", dir ? dir : ".");
    snprintf(err_path, sizeof err_path, "%s.err", path);

    printf("A store under a DEK with its first 8 bytes cleared\n\n");
    if (!setup(path)) { printf("  cannot set up the token at %s\n", path); return 2; }

    ok(resave(path, 8), "the store is saved under the damaged DEK");
    ok(slurp(path) && dek_of(dek) && !opens(dek), "and no longer opens with the DEK");
    capture();
    fhsm_token_t *t = open_login(path);
    int rep = repaired();
    ok(has_key(t), "a login finds the key, with its value and its flags");
    /* tests/test_unwrap_damaged.c looks for the same words. */
    ok(rep == 1, "and says on stderr that it recovered the store");
    ok(t && fhsm_token_object_add(t, CKO_SECRET_KEY_, CKK_AES_, "late", KEY, sizeof KEY,
                                  NULL, 0, FHSM_OBJF_SENSITIVE, &h) == FHSM_RV_OK,
       "a key can be added");
    fhsm_token_close(t);
    ok(slurp(path) && dek_of(dek) && opens(dek), "the store is under the DEK again");
    capture();
    t = open_login(path);
    rep = repaired();
    ok(has_key(t), "a later login finds the key");
    ok(rep == 0, "with nothing to recover");
    fhsm_token_close(t);

    /* Only that damage: a store under any other key is not taken in. */
    ok(setup(path) && resave(path, 0), "a store under the DEK with one bit changed");
    t = open_login(path);
    ok(t && !has_key(t), "is not loaded");
    fhsm_token_close(t);
    ok(setup(path) && resave(path, 16), "a store under the DEK with 16 bytes cleared");
    t = open_login(path);
    ok(t && !has_key(t), "is not loaded either");
    fhsm_token_close(t);

    unlink(path);
    unlink(err_path);
    printf("\n%s : %d failure(s)\n", g_fail ? "FAIL" : "PASS", g_fail);
    return g_fail ? 1 : 0;
}
