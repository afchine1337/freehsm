/* SPDX-License-Identifier: Apache-2.0
 * SPDX-FileCopyrightText: 2026 Simorgh Labs
 *
 * A store under 32 zero bytes is not taken in unless it is asked for.
 *
 * Up to 2.5.0 a wrong PIN could leave the store encrypted under a DEK of 32
 * zero bytes (tests/test_wrong_pin_store.c), and from 2.5.1 a login read such
 * a store so that its owner got the objects back. Anyone can encrypt under 32
 * zero bytes: whoever could write the token file could put in it objects of
 * their own, CKA_TRUSTED included, and the owner's next login took them in
 * and encrypted them under the real DEK.
 *
 * The store below is made from what the file shows in clear, its serial
 * number, and from the documented record format: no PIN, no DEK. It is also
 * what a store damaged by 2.5.0 looks like to the reader. The login must
 * leave it alone, in memory and on disk, unless
 * FHSM_RECOVER_ZERO_KEY_STORE names this token's serial number.
 */
#include "fhsm_common.h"
#include "fhsm_crypto.h"
#include "fhsm_token.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define USER_PIN "userpin1234"
#define SO_PIN   "sopin1234"
#define RECOVER  "FHSM_RECOVER_ZERO_KEY_STORE"
#define CKO_SECRET_KEY_ 4u
#define CKK_AES_        0x1fu
#define TOK_HDR_SZ      317     /* docs/TOKEN_STORE_FORMAT.md */
#define V4_MAGIC        0xF5B40004u
#define V4_FIXED        912u

static int g_fail = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) g_fail++;
}

static const uint8_t ZERO[32];
static const uint8_t KEY[32]     = { 0x11, 0x22, 0x33 };
static const uint8_t PLANTED[32] = { 0xaa, 0xbb, 0xcc };

static void put32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = (uint8_t)(v >> (8 * i));
}

/* Replace what follows the header by a store of one key, "planted", trusted,
 * under 32 zero bytes. */
static int plant(const char *path) {
    uint8_t hdr[TOK_HDR_SZ];
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t got = fread(hdr, 1, sizeof hdr, f);
    fclose(f);
    if (got != sizeof hdr) return 0;
    const char *serial = (const char *)hdr + 72;

    uint8_t pt[12 + 4 + V4_FIXED + sizeof PLANTED] = { 0 };
    put32(pt, V4_MAGIC);
    put32(pt + 4, 1);                              /* one object */
    put32(pt + 8, 100);                            /* next handle */
    put32(pt + 12, V4_FIXED + sizeof PLANTED);
    uint8_t *r = pt + 16;
    put32(r, 99);
    put32(r + 4, CKO_SECRET_KEY_);
    put32(r + 8, CKK_AES_);
    put32(r + 12, sizeof PLANTED);
    memcpy(r + 16, "planted", 7);
    r[116] = FHSM_OBJF_SENSITIVE | FHSM_OBJF_TRUSTED;
    memcpy(r + V4_FIXED, PLANTED, sizeof PLANTED);

    uint8_t bh[16], ct[sizeof pt], tag[16];
    size_t cl = sizeof ct;
    put32(bh, sizeof pt);
    memset(bh + 4, 0x42, 12);
    if (fhsm_aes_gcm_encrypt(FHSM_SLICE(ZERO, 32), FHSM_SLICE(bh + 4, 12),
                             FHSM_SLICE(serial, strlen(serial)),
                             FHSM_SLICE(pt, sizeof pt), ct, &cl, tag) != FHSM_RV_OK
        || cl != sizeof ct) return 0;
    f = fopen(path, "wb");
    if (!f) return 0;
    int good = fwrite(hdr, 1, sizeof hdr, f) == sizeof hdr
            && fwrite(bh, 1, sizeof bh, f) == sizeof bh
            && fwrite(ct, 1, sizeof ct, f) == sizeof ct
            && fwrite(tag, 1, sizeof tag, f) == sizeof tag;
    return fclose(f) == 0 && good;
}

/* What follows the header, into buf. */
static size_t body(const char *path, uint8_t *buf, size_t cap) {
    FILE *f = fopen(path, "rb");
    size_t n = 0;
    if (!f) return 0;
    if (fseek(f, TOK_HDR_SZ, SEEK_SET) == 0) n = fread(buf, 1, cap, f);
    fclose(f);
    return n;
}

static fhsm_token_t *open_login(const char *path) {
    fhsm_token_t *t = NULL;
    if (fhsm_token_load(path, &t) != FHSM_RV_OK || !t) return NULL;
    if (fhsm_token_login(t, FHSM_ROLE_USER, USER_PIN, strlen(USER_PIN)) == FHSM_RV_OK)
        return t;
    fhsm_token_close(t);
    return NULL;
}

static uint32_t find(fhsm_token_t *t, const char *label) {
    uint32_t h[2] = { 0, 0 };
    size_t n = 0;
    if (fhsm_token_object_find(t, NULL, label, h, 2, &n) != FHSM_RV_OK || n != 1) return 0;
    return h[0];
}

int main(void)
{
    const char *dir = getenv("FHSM_TOKENS_DIR");
    char path[512], serial[64];
    static uint8_t before[8192], after[8192];
    uint32_t h = 0;
    snprintf(path, sizeof path, "%s/zerokey.tok", dir ? dir : ".");
    unlink(path);
    setenv(RECOVER, "", 1);

    printf("A store under 32 zero bytes\n\n");

    fhsm_token_t *t = NULL;
    if (fhsm_token_init(path, SO_PIN, "zerokey", &t) != FHSM_RV_OK || !t
        || fhsm_token_login(t, FHSM_ROLE_SO, SO_PIN, strlen(SO_PIN)) != FHSM_RV_OK
        || fhsm_token_init_user_pin(t, USER_PIN) != FHSM_RV_OK) {
        printf("  cannot set up the token at %s\n", path);
        return 2;
    }
    snprintf(serial, sizeof serial, "%s", fhsm_token_serial(t));
    fhsm_token_close(t);
    t = open_login(path);
    ok(t && fhsm_token_object_add(t, CKO_SECRET_KEY_, CKK_AES_, "kept", KEY, sizeof KEY,
                                  NULL, 0, FHSM_OBJF_SENSITIVE, &h) == FHSM_RV_OK,
       "the token holds a key");
    fhsm_token_close(t);

    /* 1. Not asked for: not taken in, and left on disk as it is. */
    ok(plant(path), "a store under zero bytes is put in the file");
    size_t nb = body(path, before, sizeof before);
    t = open_login(path);
    ok(t != NULL, "the PIN still opens the token");
    ok(t && !find(t, "planted"), "the planted key is not in it");
    h = 0;
    ok(t && fhsm_token_object_add(t, CKO_SECRET_KEY_, CKK_AES_, "late", KEY, sizeof KEY,
                                  NULL, 0, FHSM_OBJF_SENSITIVE, &h) != FHSM_RV_OK,
       "a key is not added over a store that was refused");
    fhsm_token_close(t);
    size_t na = body(path, after, sizeof after);
    ok(nb > 0 && na >= nb && memcmp(before, after, nb) == 0,
       "the store on disk is as it was");

    /* 2. Asked for another token, or in general: the same. */
    setenv(RECOVER, "1", 1);
    t = open_login(path);
    ok(t && !find(t, "planted"), "nor with " RECOVER "=1");
    fhsm_token_close(t);
    char other[80];
    snprintf(other, sizeof other, "%s0", serial);
    setenv(RECOVER, other, 1);
    t = open_login(path);
    ok(t && !find(t, "planted"), "nor with another token's serial number");
    fhsm_token_close(t);

    /* 3. Asked for this one: recovered, and under the DEK from then on. */
    setenv(RECOVER, serial, 1);
    t = open_login(path);
    h = t ? find(t, "planted") : 0;
    ok(h != 0, "with this token's serial number, the store is recovered");
    uint8_t fl = 0xff;
    ok(h && fhsm_token_object_get_flags(t, h, &fl) == FHSM_RV_OK
       && !(fl & FHSM_OBJF_TRUSTED), "its key is not trusted");
    ok(h && (fl & FHSM_OBJF_SENSITIVE), "and is still sensitive");
    fhsm_token_close(t);
    setenv(RECOVER, "", 1);
    t = open_login(path);
    h = t ? find(t, "planted") : 0;
    ok(h != 0, "a later login finds it without the variable");
    const uint8_t *v = NULL;
    size_t vl = 0;
    ok(h && fhsm_token_object_get(t, h, &v, &vl, NULL, NULL) == FHSM_RV_OK
       && vl == sizeof PLANTED && memcmp(v, PLANTED, vl) == 0, "with its value");
    h = 0;
    ok(t && fhsm_token_object_add(t, CKO_SECRET_KEY_, CKK_AES_, "late", KEY, sizeof KEY,
                                  NULL, 0, FHSM_OBJF_SENSITIVE, &h) == FHSM_RV_OK,
       "and a key can be added again");
    fhsm_token_close(t);

    unlink(path);
    printf("\n%s : %d failure(s)\n", g_fail ? "FAIL" : "PASS", g_fail);
    return g_fail ? 1 : 0;
}
