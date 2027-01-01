/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_p11_template.c --- templates as typed, values as shown
 * (docs/fhsm-gui-expert-plan.md, stage 2). No module.
 *
 *   (1) each kind of value is read into the bytes PKCS#11 expects: CK_BBOOL,
 *       CK_ULONG by name or number, text, CK_DATE, a mechanism array, a curve
 *       OID, an X.509 name, hex, a file
 *   (2) comments, blank lines and a missing CKA_ prefix are taken
 *   (3) a mistake is refused with its line number, and leaves nothing behind
 *   (4) what p11_attr_text shows reads back, through p11_tmpl_parse, as the
 *       same bytes -- so the window's values can be copied into a template
 *   (5) a long value is cut, and says how long it was
 *   (6) a key's secret attributes, and no others, are known as such
 * ========================================================================= */
#include "p11_template.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static int bytes_are(const struct p11_attr *a, const void *want, size_t n) {
    return a->len == n && (n == 0 || memcmp(a->value, want, n) == 0);
}

static int ulong_is(const struct p11_attr *a, unsigned long v) {
    return bytes_are(a, &v, sizeof v);
}

/* text -> bytes -> text -> bytes: the two byte strings are equal. */
static int round_trip(unsigned long type, const unsigned char *v, size_t len) {
    char shown[1024], line[1200], err[200];
    p11_attr_text(type, v, len, shown, sizeof shown);
    snprintf(line, sizeof line, "0x%lx = %s\n", type, shown);
    struct p11_tmpl t;
    if (p11_tmpl_parse(line, &t, err, sizeof err)) {
        printf("    0x%lx: \"%s\" does not read back: %s\n", type, shown, err);
        return 0;
    }
    int same = t.n == 1 && t.a[0].type == type && bytes_are(&t.a[0], v, len);
    if (!same) printf("    0x%lx: \"%s\" reads back differently\n", type, shown);
    p11_tmpl_free(&t);
    return same;
}

int main(int argc, char **argv) {
    char err[256];
    struct p11_tmpl t;
    printf("PKCS#11 templates\n\n");

    /* (1) and (2) */
    const char *text =
        "# a secret key\n"
        "CKA_CLASS = CKO_SECRET_KEY\n"
        "\n"
        "KEY_TYPE = CKK_AES          # the prefix may go\n"
        "CKA_VALUE_LEN = 0x20\n"
        "CKA_TOKEN = true\n"
        "CKA_SENSITIVE = no\n"
        "CKA_LABEL = my key\n"
        "CKA_APPLICATION = \"a \\\"quoted\\\" # not a comment\"\n"
        "CKA_START_DATE = 2026-12-14\n"
        "CKA_END_DATE =\n"
        "CKA_ALLOWED_MECHANISMS = [CKM_AES_GCM, 0x2109]\n"
        "CKA_EC_PARAMS = P-256\n"
        "CKA_SUBJECT = /CN=test/O=Simorgh\n"
        "CKA_ID = a1:b2 c3\n"
        "CKA_VALUE = hex:00ff\n";
    int rc = p11_tmpl_parse(text, &t, err, sizeof err);
    if (rc) printf("    %s\n", err);
    ok(rc == 0 && t.n == 14, "a template of every kind is read");
    if (rc == 0 && t.n == 14) {
        unsigned long aes_gcm_kw[2] = { 0x1087UL, 0x2109UL };
        static const unsigned char p256[] = { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
        ok(t.a[0].type == 0x000 && ulong_is(&t.a[0], 4), "CKO_SECRET_KEY, as a CK_ULONG");
        ok(t.a[1].type == 0x100 && ulong_is(&t.a[1], 0x1F), "KEY_TYPE without its prefix, CKK_AES");
        ok(ulong_is(&t.a[2], 32), "a number in hex");
        ok(bytes_are(&t.a[3], "\1", 1) && bytes_are(&t.a[4], "\0", 1), "CK_BBOOLs");
        ok(bytes_are(&t.a[5], "my key", 6), "bare text, trimmed");
        ok(bytes_are(&t.a[6], "a \"quoted\" # not a comment", 26), "quoted text, escapes, a # inside quotes");
        ok(bytes_are(&t.a[7], "20261214", 8) && t.a[8].len == 0, "a CK_DATE, and an empty one");
        ok(bytes_are(&t.a[9], aes_gcm_kw, sizeof aes_gcm_kw), "a mechanism array, by name and number");
        ok(bytes_are(&t.a[10], p256, sizeof p256), "a curve by its NIST name, as its DER OID");
        ok(t.a[11].len > 10 && t.a[11].value[0] == 0x30, "an X.509 name, as DER");
        ok(bytes_are(&t.a[12], "\xa1\xb2\xc3", 3), "bytes in hex, with separators");
        ok(bytes_are(&t.a[13], "\x00\xff", 2), "hex: for any attribute");
        p11_tmpl_free(&t);
    }
    ok(p11_tmpl_parse("", &t, err, sizeof err) == 0 && t.n == 0, "an empty template is no attribute");

    /* A file's contents, when one is given: this source file. */
    if (argc > 1) {
        char line[1100];
        snprintf(line, sizeof line, "CKA_VALUE = file:%s\n", argv[1]);
        FILE *f = fopen(argv[1], "rb");
        long size = -1;
        if (f) { fseek(f, 0, SEEK_END); size = ftell(f); fclose(f); }
        ok(p11_tmpl_parse(line, &t, err, sizeof err) == 0 && t.n == 1
           && (long)t.a[0].len == size, "file: reads the whole file");
        p11_tmpl_free(&t);
    }

    /* (3) */
    struct { const char *text, *want; } bad[] = {
        { "CKA_LABEL = x\nCKA_TOKEN = maybe\n",      "line 2:" },
        { "CKA_NOPE = 1\n",                          "not an attribute" },
        { "CKA_LABEL\n",                             "no '='" },
        { "CKA_CLASS = CKO_NOPE\n",                  "neither" },
        { "CKA_ID = abc\n",                          "odd number" },
        { "CKA_ID = zz\n",                           "not a hex digit: text goes in double quotes" },
        { "CKA_START_DATE = 14/12/2026\n",           "not a date" },
        { "CKA_ALLOWED_MECHANISMS = CKM_NOPE\n",     "not a mechanism" },
        { "CKA_EC_PARAMS = no-such-curve\n",         "not a curve" },
        { "CKA_LABEL = \"open\n",                    "closing quote" },
        { "CKA_WRAP_TEMPLATE = x\n",                 "nested template" },
        { "CKA_VALUE = file:/no/such/file\n",        "cannot read" },
    };
    int refused = 0;
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        t.n = 99;
        int r = p11_tmpl_parse(bad[i].text, &t, err, sizeof err);
        int good = r == -1 && t.n == 0 && t.a == NULL && strstr(err, bad[i].want);
        if (!good) printf("    \"%s\": %s\n", bad[i].text, err);
        refused += good;
    }
    ok(refused == (int)(sizeof bad / sizeof bad[0]), "every mistake is refused, saying where and why");

    /* (4) */
    unsigned long cls = 3, mechs[3] = { 0x1087UL, 0x80004202UL, 0x12345UL }, bits = 3072;
    static const unsigned char p384[] = { 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22 };
    static const unsigned char odd[] = { 0x06, 0x03, 0x2A, 0x03, 0x04 };    /* OID 1.2.3.4 */
    static const unsigned char label[] = "tab\there \"q\" \\ caf\xc3\xa9 \x01";
    static const unsigned char raw[] = { 0x00, 0x01, 0xfe, 0xff };
    int all = round_trip(0x000, (const unsigned char *)&cls, sizeof cls)
            & round_trip(0x121, (const unsigned char *)&bits, sizeof bits)
            & round_trip(0x40000600UL, (const unsigned char *)mechs, sizeof mechs)
            & round_trip(0x003, label, sizeof label - 1)
            & round_trip(0x110, (const unsigned char *)"19991231", 8)
            & round_trip(0x111, NULL, 0)
            & round_trip(0x180, p384, sizeof p384)
            & round_trip(0x180, odd, sizeof odd)
            & round_trip(0x102, raw, sizeof raw)
            & round_trip(0x11, raw, sizeof raw)
            & round_trip(0x108, (const unsigned char *)"\0", 1);
    ok(all, "what is shown reads back as the same bytes");
    char shown[256];
    ok(!strcmp(p11_attr_text(0x000, (const unsigned char *)&cls, sizeof cls, shown, sizeof shown),
               "CKO_PRIVATE_KEY"), "a class is shown by name");
    ok(!strcmp(p11_attr_text(0x180, p384, sizeof p384, shown, sizeof shown), "secp384r1"),
       "a curve is shown by name");

    /* (5) */
    unsigned char big[300];
    for (size_t i = 0; i < sizeof big; i++) big[i] = (unsigned char)i;
    char small[64];
    p11_attr_text(0x011, big, sizeof big, small, sizeof small);
    ok(strlen(small) < sizeof small && strstr(small, "(300 bytes)"),
       "a long value is cut, and says how long it was");

    /* (6) CKA_VALUE, CKA_PRIVATE_EXPONENT .. CKA_COEFFICIENT, CKA_SEED */
    int secrets = 0;
    for (unsigned long ty = 0; ty < 0x700; ty++) secrets += p11_attr_is_secret(ty) != 0;
    ok(secrets == 8 && p11_attr_is_secret(0x011) && p11_attr_is_secret(0x123)
       && p11_attr_is_secret(0x128) && p11_attr_is_secret(0x637),
       "the secret attributes are known, CKA_SEED among them");

    printf("\n%s: %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return fails ? 1 : 0;
}
