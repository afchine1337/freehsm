/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * tools/p11_template.c --- attribute templates, typed and read. See
 * p11_template.h.
 *
 *  Pure text and bytes, no module: tests/test_p11_template.c runs it
 *  anywhere. OpenSSL only names curves and X.509 names.
 * ========================================================================= */
#include "p11_template.h"
#include "p11_names.h"

#include <openssl/asn1.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FILE_MAX (1024UL * 1024UL)

/* --- what each attribute holds ------------------------------------------- */

enum p11_attr_kind p11_attr_kind_of(unsigned long t) {
    switch (t) {
    case 0x001: case 0x002: case 0x086: case 0x103: case 0x104: case 0x105:
    case 0x106: case 0x107: case 0x108: case 0x109: case 0x10A: case 0x10B:
    case 0x10C: case 0x162: case 0x163: case 0x164: case 0x165: case 0x170:
    case 0x171: case 0x172: case 0x202: case 0x210: case 0x301: case 0x302:
    case 0x633: case 0x634:
        return P11_KIND_BOOL;
    case 0x000: case 0x080: case 0x087: case 0x088: case 0x08C: case 0x100:
    case 0x121: case 0x133: case 0x134: case 0x160: case 0x161: case 0x166:
    case 0x300: case 0x500: case 0x601: case 0x61D:
        return P11_KIND_ULONG;
    case 0x003: case 0x004: case 0x010: case 0x089:
        return P11_KIND_STRING;
    case 0x110: case 0x111:
        return P11_KIND_DATE;
    case 0x40000600UL:
        return P11_KIND_MECHS;
    case 0x081: case 0x101:
        return P11_KIND_DER_NAME;
    case 0x180:
        return P11_KIND_EC_PARAMS;
    case 0x40000211UL: case 0x40000212UL: case 0x40000213UL:
        return P11_KIND_TEMPLATE;
    default:
        return P11_KIND_BYTES;
    }
}

int p11_attr_is_secret(unsigned long t) {
    return t == 0x011 || (t >= 0x123 && t <= 0x128) || t == 0x637;
}

/* --- small text helpers -------------------------------------------------- */

static char *trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n && isspace((unsigned char)s[n-1])) s[--n] = '\0';
    return s;
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* A growing byte buffer. */
struct buf { unsigned char *p; size_t n, cap; int oom; };

static void put(struct buf *b, const void *v, size_t n) {
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 32;
        while (c < b->n + n) c *= 2;
        unsigned char *q = malloc(c);
        if (!q) { b->oom = 1; return; }
        if (b->p) { memcpy(q, b->p, b->n); OPENSSL_cleanse(b->p, b->cap); free(b->p); }
        b->p = q; b->cap = c;
    }
    memcpy(b->p + b->n, v, n);
    b->n += n;
}

static void put_ulong(struct buf *b, unsigned long v) { put(b, &v, sizeof v); }

static void buf_drop(struct buf *b) {
    if (b->p) { OPENSSL_cleanse(b->p, b->cap); free(b->p); }
    memset(b, 0, sizeof *b);
}

/* --- reading one value --------------------------------------------------- */

struct perr { char *msg; size_t cap; int line; };

#if defined(__GNUC__) || defined(__clang__)
__attribute__((format(printf, 2, 3)))
#endif
static int fail(struct perr *pe, const char *fmt, ...) {
    int w = pe->line ? snprintf(pe->msg, pe->cap, "line %d: ", pe->line) : 0;
    if (w < 0 || (size_t)w >= pe->cap) return -1;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(pe->msg + w, pe->cap - (size_t)w, fmt, ap);
    va_end(ap);
    return -1;
}

static int parse_hex(const char *s, struct buf *b, struct perr *pe) {
    int hi = -1;
    for (; *s; s++) {
        if (isspace((unsigned char)*s) || *s == ':') continue;
        int v = hexval((unsigned char)*s);
        /* Most often text typed bare: say how text is written. */
        if (v < 0) return fail(pe, "'%c' is not a hex digit: text goes in double quotes, "
                                   "\"like this\"", *s);
        if (hi < 0) hi = v;
        else { unsigned char c = (unsigned char)(hi << 4 | v); put(b, &c, 1); hi = -1; }
    }
    if (hi >= 0) return fail(pe, "an odd number of hex digits");
    return 0;
}

static int parse_file(const char *path, struct buf *b, struct perr *pe) {
    FILE *f = fopen(path, "rb");
    if (!f) return fail(pe, "cannot read %s: %s", path, strerror(errno));
    unsigned char chunk[4096];
    size_t r;
    while ((r = fread(chunk, 1, sizeof chunk, f)) > 0) {
        put(b, chunk, r);
        if (b->n > FILE_MAX) { fclose(f); return fail(pe, "%s is over 1 MiB", path); }
    }
    int bad = ferror(f);
    fclose(f);
    OPENSSL_cleanse(chunk, sizeof chunk);
    return bad ? fail(pe, "cannot read %s", path) : 0;
}

/* "text", with \" \\ \n \t and \xNN. */
static int parse_quoted(char *s, struct buf *b, struct perr *pe) {
    s++;                                        /* the opening quote */
    for (; *s && *s != '"'; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '\\') {
            s++;
            if      (*s == '"' || *s == '\\') c = (unsigned char)*s;
            else if (*s == 'n') c = '\n';
            else if (*s == 't') c = '\t';
            else if (*s == 'x' && hexval((unsigned char)s[1]) >= 0 && hexval((unsigned char)s[2]) >= 0) {
                c = (unsigned char)(hexval((unsigned char)s[1]) << 4 | hexval((unsigned char)s[2]));
                s += 2;
            } else return fail(pe, "an unknown escape in a quoted value");
        }
        put(b, &c, 1);
    }
    if (*s != '"') return fail(pe, "a quoted value without its closing quote");
    if (*trim(s + 1)) return fail(pe, "text after the closing quote");
    return 0;
}

static int parse_number(const char *s, unsigned long *out) {
    if (!*s) return -1;
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 0);
    if (errno || *end || *s == '-') return -1;
    *out = v;
    return 0;
}

static int parse_ulong(const char *s, unsigned long *v, struct perr *pe) {
    if (p11_const_parse(s, v) == 0 || parse_number(s, v) == 0) return 0;
    return fail(pe, "\"%s\" is neither a CKO_, CKK_, CKC_ or CKM_ name nor a number", s);
}

static int parse_bool(const char *s, struct buf *b, struct perr *pe) {
    unsigned char c;
    if (!strcmp(s, "true") || !strcmp(s, "yes") || !strcmp(s, "1") || !strcmp(s, "CK_TRUE")) c = 1;
    else if (!strcmp(s, "false") || !strcmp(s, "no") || !strcmp(s, "0") || !strcmp(s, "CK_FALSE")) c = 0;
    else return fail(pe, "\"%s\" is not true or false", s);
    put(b, &c, 1);
    return 0;
}

/* YYYY-MM-DD or YYYYMMDD; empty is an empty CK_DATE. */
static int parse_date(const char *s, struct buf *b, struct perr *pe) {
    if (!*s) return 0;
    char d[8];
    size_t k = 0;
    for (const char *p = s; *p; p++) {
        if (*p == '-' && (p - s == 4 || p - s == 7)) continue;
        if (!isdigit((unsigned char)*p) || k == 8) return fail(pe, "\"%s\" is not a date (YYYY-MM-DD)", s);
        d[k++] = *p;
    }
    if (k != 8) return fail(pe, "\"%s\" is not a date (YYYY-MM-DD)", s);
    put(b, d, 8);
    return 0;
}

static int parse_mechs(char *s, struct buf *b, struct perr *pe) {
    size_t n = strlen(s);
    if (n && s[0] == '[' && s[n-1] == ']') { s[n-1] = '\0'; s++; }
    for (char *tok = s, *next; tok; tok = next) {
        next = strchr(tok, ',');
        if (next) *next++ = '\0';
        char *t = trim(tok);
        if (!*t) { if (next || b->n) return fail(pe, "an empty mechanism in the list"); continue; }
        unsigned long m;
        if (p11_ckm_parse(t, &m) && parse_number(t, &m))
            return fail(pe, "\"%s\" is not a mechanism", t);
        put_ulong(b, m);
    }
    return 0;
}

static int parse_curve(const char *s, struct buf *b, struct perr *pe) {
    int nid = EC_curve_nist2nid(s);
    ASN1_OBJECT *o = nid != NID_undef ? OBJ_nid2obj(nid) : OBJ_txt2obj(s, 0);
    if (!o) return fail(pe, "\"%s\" is not a curve OpenSSL knows", s);
    unsigned char *der = NULL;
    int n = i2d_ASN1_OBJECT(o, &der);
    ASN1_OBJECT_free(o);
    if (n <= 0) return fail(pe, "cannot encode the curve \"%s\"", s);
    put(b, der, (size_t)n);
    OPENSSL_free(der);
    return 0;
}

/* "/CN=name/O=org", as X509_NAME_oneline writes it. */
static int parse_name(char *s, struct buf *b, struct perr *pe) {
    X509_NAME *nm = X509_NAME_new();
    if (!nm) return fail(pe, "out of memory");
    int rc = 0;
    for (char *tok = s + 1, *next; tok && !rc; tok = next) {
        next = strchr(tok, '/');
        if (next) *next++ = '\0';
        if (!*tok) continue;
        char *eq = strchr(tok, '=');
        if (!eq) { rc = fail(pe, "\"%s\" is not FIELD=value", tok); break; }
        *eq = '\0';
        if (!X509_NAME_add_entry_by_txt(nm, tok, MBSTRING_UTF8, (unsigned char *)(eq + 1), -1, -1, 0)) {
            rc = fail(pe, "\"%s\" is not a name field OpenSSL knows", tok);
            break;
        }
    }
    unsigned char *der = NULL;
    int n = rc ? 0 : i2d_X509_NAME(nm, &der);
    if (!rc && n <= 0) rc = fail(pe, "cannot encode the name");
    if (!rc) put(b, der, (size_t)n);
    OPENSSL_free(der);
    X509_NAME_free(nm);
    return rc;
}

static int parse_value(unsigned long type, char *v, struct buf *b, struct perr *pe) {
    if (!strncmp(v, "hex:", 4))  return parse_hex(v + 4, b, pe);
    if (!strncmp(v, "file:", 5)) return parse_file(trim(v + 5), b, pe);
    switch (p11_attr_kind_of(type)) {
    case P11_KIND_BOOL:   return parse_bool(v, b, pe);
    case P11_KIND_ULONG: {
        unsigned long u;
        if (parse_ulong(v, &u, pe)) return -1;
        put_ulong(b, u);
        return 0;
    }
    case P11_KIND_STRING:
        if (*v == '"') return parse_quoted(v, b, pe);
        put(b, v, strlen(v));
        return 0;
    case P11_KIND_DATE:      return parse_date(v, b, pe);
    case P11_KIND_MECHS:     return parse_mechs(v, b, pe);
    case P11_KIND_EC_PARAMS: return *v ? parse_curve(v, b, pe) : 0;
    case P11_KIND_DER_NAME:
        if (*v == '/') return parse_name(v, b, pe);
        return parse_hex(v, b, pe);
    case P11_KIND_TEMPLATE:
        return fail(pe, "a nested template cannot be typed here");
    case P11_KIND_BYTES:
    default:
        if (*v == '"') return parse_quoted(v, b, pe);
        return parse_hex(v, b, pe);
    }
}

/* --- bytes alone ---------------------------------------------------------- */

int p11_bytes_parse(const char *text, unsigned char **out, size_t *len,
                    char *err, size_t cap) {
    struct perr pe = { err, cap, 0 };
    *out = NULL; *len = 0;
    if (cap) err[0] = '\0';
    if (!text) return 0;
    size_t tl = strlen(text);
    char *copy = malloc(tl + 1);
    if (!copy) { snprintf(err, cap, "out of memory"); return -1; }
    memcpy(copy, text, tl + 1);
    char *v = trim(copy);
    struct buf b = { 0 };
    int rc = parse_value(0x011UL /* CKA_VALUE: bytes */, v, &b, &pe);
    if (!rc && b.oom) rc = fail(&pe, "out of memory");
    if (!rc && b.n) {
        *out = malloc(b.n);
        if (!*out) rc = fail(&pe, "out of memory");
        else { memcpy(*out, b.p, b.n); *len = b.n; }
    }
    buf_drop(&b);
    OPENSSL_cleanse(copy, tl);
    free(copy);
    return rc;
}

/* --- templates ----------------------------------------------------------- */

void p11_tmpl_free(struct p11_tmpl *t) {
    if (!t) return;
    for (size_t i = 0; i < t->n; i++) {
        if (t->a[i].value) { OPENSSL_cleanse(t->a[i].value, t->a[i].len); free(t->a[i].value); }
    }
    free(t->a);
    t->a = NULL; t->n = 0;
}

int p11_tmpl_parse(const char *text, struct p11_tmpl *out, char *err, size_t cap) {
    struct perr pe = { err, cap, 0 };
    out->a = NULL; out->n = 0;
    if (cap) err[0] = '\0';
    if (!text) return 0;
    size_t tl = strlen(text);
    char *copy = malloc(tl + 1);
    if (!copy) { snprintf(err, cap, "out of memory"); return -1; }
    memcpy(copy, text, tl + 1);
    size_t room = 0;
    int rc = 0;
    char *save = copy;
    for (char *line = copy; line && !rc; ) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        pe.line++;
        /* A '#' outside quotes starts a comment. */
        int inq = 0;
        for (char *p = line; *p; p++) {
            if (*p == '\\' && inq && p[1]) { p++; continue; }
            if (*p == '"') inq = !inq;
            else if (*p == '#' && !inq) { *p = '\0'; break; }
        }
        char *l = trim(line);
        line = nl ? nl + 1 : NULL;
        if (!*l) continue;

        char *eq = strchr(l, '=');
        if (!eq) { rc = fail(&pe, "no '=': write NAME = value"); break; }
        *eq = '\0';
        char *name = trim(l), *val = trim(eq + 1);
        unsigned long type;
        if (p11_cka_parse(name, &type) && parse_number(name, &type)) {
            rc = fail(&pe, "\"%s\" is not an attribute", name);
            break;
        }
        struct buf b = { 0 };
        if (parse_value(type, val, &b, &pe)) { buf_drop(&b); rc = -1; break; }
        if (b.oom) { buf_drop(&b); rc = fail(&pe, "out of memory"); break; }
        if (out->n == room) {
            size_t nr = room ? room * 2 : 8;
            struct p11_attr *na = realloc(out->a, nr * sizeof *na);
            if (!na) { buf_drop(&b); rc = fail(&pe, "out of memory"); break; }
            out->a = na; room = nr;
        }
        /* Exactly the value's length: what is handed to the module. */
        unsigned char *v = NULL;
        if (b.n) {
            v = malloc(b.n);
            if (!v) { buf_drop(&b); rc = fail(&pe, "out of memory"); break; }
            memcpy(v, b.p, b.n);
        }
        out->a[out->n].type = type;
        out->a[out->n].value = v;
        out->a[out->n].len = b.n;
        out->n++;
        buf_drop(&b);
    }
    OPENSSL_cleanse(save, tl);
    free(save);
    if (rc) p11_tmpl_free(out);
    return rc;
}

/* --- showing a value ----------------------------------------------------- */

struct txt { char *p; size_t cap, n; };

#if defined(__GNUC__) || defined(__clang__)
__attribute__((format(printf, 2, 3)))
#endif
static void tput(struct txt *t, const char *fmt, ...) {
    if (t->n + 1 >= t->cap) return;
    va_list ap;
    va_start(ap, fmt);
    int w = vsnprintf(t->p + t->n, t->cap - t->n, fmt, ap);
    va_end(ap);
    if (w < 0) return;
    t->n += (size_t)w;
    if (t->n >= t->cap) t->n = t->cap - 1;
}

static void show_hex(struct txt *t, const unsigned char *v, size_t len) {
    /* Room for the suffix, so a cut value says that it was cut. */
    size_t room = t->cap > t->n + 40 ? (t->cap - t->n - 40) / 2 : 0;
    size_t shown = len < room ? len : room;
    if (shown > 4 && shown < len) shown -= 4;
    tput(t, "hex:");
    for (size_t i = 0; i < shown; i++) tput(t, "%02x", v[i]);
    if (shown < len) tput(t, "... (%zu bytes)", len);
}

static void show_quoted(struct txt *t, const unsigned char *v, size_t len) {
    tput(t, "\"");
    for (size_t i = 0; i < len; i++) {
        unsigned char c = v[i];
        if (c == '"' || c == '\\') tput(t, "\\%c", c);
        else if (c == '\n') tput(t, "\\n");
        else if (c == '\t') tput(t, "\\t");
        /* UTF-8 bytes pass; other control bytes are escaped. */
        else if (c < 0x20 || c == 0x7F) tput(t, "\\x%02x", c);
        else tput(t, "%c", c);
    }
    tput(t, "\"");
}

static const char *ulong_name(unsigned long type, unsigned long v) {
    switch (type) {
    case 0x000: return p11_cko_name(v);
    case 0x100: return p11_ckk_name(v);
    case 0x080: return p11_ckc_name(v);
    case 0x08C: case 0x166: case 0x500: return p11_ckm_name(v);
    default:    return NULL;
    }
}

char *p11_attr_text(unsigned long type, const unsigned char *v, size_t len,
                    char *out, size_t cap) {
    struct txt t = { out, cap, 0 };
    if (!cap) return out;
    out[0] = '\0';
    if (len && !v) return out;
    switch (p11_attr_kind_of(type)) {
    case P11_KIND_BOOL:
        if (len == 1) { tput(&t, "%s", v[0] ? "true" : "false"); return out; }
        break;
    case P11_KIND_ULONG:
        if (len == sizeof(unsigned long)) {
            unsigned long u;
            memcpy(&u, v, sizeof u);
            const char *nm = ulong_name(type, u);
            if (nm) tput(&t, "%s", nm);
            else    tput(&t, "%lu", u);
            return out;
        }
        break;
    case P11_KIND_STRING:
        show_quoted(&t, v, len);
        return out;
    case P11_KIND_DATE: {
        if (len == 0) return out;
        int digits = len == 8;
        for (size_t i = 0; digits && i < 8; i++) digits = isdigit(v[i]) != 0;
        if (digits) {
            tput(&t, "%.4s-%.2s-%.2s", (const char *)v, (const char *)v + 4, (const char *)v + 6);
            return out;
        }
        break;
    }
    case P11_KIND_MECHS:
        if (len % sizeof(unsigned long) == 0) {
            for (size_t i = 0; i < len / sizeof(unsigned long); i++) {
                unsigned long m;
                memcpy(&m, v + i * sizeof m, sizeof m);
                const char *nm = p11_ckm_name(m);
                if (nm) tput(&t, "%s%s", i ? ", " : "", nm);
                else    tput(&t, "%s0x%lx", i ? ", " : "", m);
            }
            return out;
        }
        break;
    case P11_KIND_DER_NAME: {
        const unsigned char *p = v;
        X509_NAME *nm = len ? d2i_X509_NAME(NULL, &p, (long)len) : NULL;
        if (nm && p == v + len) {
            char *one = X509_NAME_oneline(nm, NULL, 0);
            if (one) { tput(&t, "%s", one); OPENSSL_free(one); X509_NAME_free(nm); return out; }
        }
        X509_NAME_free(nm);
        break;
    }
    case P11_KIND_EC_PARAMS: {
        const unsigned char *p = v;
        ASN1_OBJECT *o = len ? d2i_ASN1_OBJECT(NULL, &p, (long)len) : NULL;
        if (o && p == v + len) {
            int nid = OBJ_obj2nid(o);
            char oid[96];
            if (nid != NID_undef) tput(&t, "%s", OBJ_nid2sn(nid));
            else if (OBJ_obj2txt(oid, sizeof oid, o, 1) > 0) tput(&t, "%s", oid);
            ASN1_OBJECT_free(o);
            if (t.n) return out;
        } else {
            ASN1_OBJECT_free(o);
        }
        break;
    }
    case P11_KIND_TEMPLATE:
    case P11_KIND_BYTES:
    default:
        break;
    }
    if (len == 0) { tput(&t, "hex:"); return out; }
    show_hex(&t, v, len);
    return out;
}
