/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * fhsm-gui --- a desktop interface over the PKI tools' operations.
 *
 *  docs/fhsm-gui-plan.md, stage 1: exploration. Load a PKCS#11 module, see its
 *  slots, log in, list the keys, generate a composite key pair -- and watch
 *  every PKCS#11 call that makes, as it happens, in the log on the right.
 *
 *  Stage 2, the Certificates tab: a certification request and a self-signed
 *  root (what fhsm-csr does), and issuing a certificate from a request (what
 *  fhsm-ca issue does), with the same defaults: a root for 3650 days, serial
 *  1; a certificate for 365 days, or 30 for a delegated OCSP responder.
 *  Inputs are read as DER or PEM; output is written as either.
 *
 *  Stage 3, the Revocation tab: what fhsm-ca revoke, crl and ocsp-respond do,
 *  on the same database file and in the same order. Recording a revocation
 *  signs nothing and needs no login; publishing a CRL and answering an OCSP
 *  request do. A new database is never written over an existing file.
 *
 *  Stage 4, the Signing tab: what fhsm-sign does. Raw detached signatures,
 *  streamed in 1 MiB blocks, and detached CMS over the SHA-512 of the data.
 *  Checking a CMS needs no login. A signature that does not match is a
 *  verdict, shown as one, and not an error.
 *
 *  Stage 5, operator mode, behind the switch at the top. The Certificates and
 *  Revocation tabs give way to three guided ones -- CA, Issue, Revoke -- that
 *  work for one CA set once, and refuse what the command line leaves to its
 *  user: re-initialising a token that holds one, a key label already on it, a certificate without CRL URLs,
 *  issuing while the published CRL is missing or expired. A revocation is
 *  published as soon as it is recorded, and the published CRL's expiry is
 *  re-read every minute. The refusals block; whoever needs the exception has
 *  exploration mode and the command-line tools, which are unchanged.
 *
 *  Expert mode, the third position of the selector at the top
 *  (docs/fhsm-gui-expert-plan.md): the module as a generic PKCS#11 manager
 *  shows it. Stage 1, the Module tab -- C_GetInfo, every slot and token
 *  with all their fields and flags by name, every mechanism with
 *  C_GetMechanismInfo -- and the Sessions tab: several sessions at once,
 *  read-only or read-write, their C_GetSessionInfo, C_Login as any user
 *  type, C_Logout, C_CloseSession, C_CloseAllSessions, C_SetPIN, C_InitPIN.
 *  Literal: what the module answers is shown, refusals included, by name.
 *  Stage 2, the Objects tab, on the session selected in the Sessions tab:
 *  C_FindObjects with a template typed as text (tools/p11_template), every
 *  attribute of an object read one by one and shown decoded, a key's secret
 *  values only on request; C_SetAttributeValue, C_CopyObject,
 *  C_CreateObject, C_DestroyObject, C_GetObjectSize, each asked once.
 *  Stage 3, the Operations tab: a mechanism and its parameter typed as text
 *  (tools/p11_mech), a key by its handle, data as bytes; digest, encrypt,
 *  decrypt, sign, verify, single-part or in parts, sign and verify with
 *  recovery, wrap, unwrap, derive, generate a key or a key pair from
 *  templates, random bytes. What comes out is shown in hex and can be saved.
 *  Stage 4, the Import / export tab: a PKCS#12 file (its key pair and its
 *  certificate under one label and one CKA_ID), a certificate, a public key;
 *  a certificate or a public key out, DER or PEM.
 *
 *  Everything it does goes through tools/pkiops, the same operations the
 *  command-line tools call, so the window adds no second way of talking to
 *  the module. Every pkiops call runs on a worker thread, one at a time, so
 *  the window stays responsive through a 200,000-iteration PIN derivation; the
 *  call log is produced on that thread and handed to this one before it
 *  touches a widget.
 *
 *  The PIN. Typed into a GtkPasswordEntry, copied into a buffer this program
 *  owns, the entry cleared at once, and the buffer wiped with OPENSSL_cleanse
 *  as soon as C_Login has answered. That is weaker than the module's own
 *  handling, and said here rather than hidden: GTK may copy what is typed
 *  internally, and the password entry's own buffer is locked against swapping
 *  only if RLIMIT_MEMLOCK has room left. Once a FreeHSM module is loaded it
 *  usually has none -- the module's secure heap is sized to the whole default
 *  limit -- and GTK says "couldn't lock 16384 bytes of memory" and carries on
 *  with ordinary memory. What this program guarantees is narrower -- the PIN is
 *  never an argument, never in the environment, never written anywhere, never
 *  in the call log, and held no longer than the toolkit allows.
 *
 *  Logging out closes the session: since v2.3.0 the module logs the token out
 *  when its last session closes. Unloading closes the session if there is one,
 *  finalises the module and forgets it, so that another can be loaded.
 *
 *  Build: make gui (needs libgtk-4-dev; not part of `make all`).
 * ========================================================================= */
#include "pkiops.h"
#include "p11_names.h"

#include <gtk/gtk.h>
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/bn.h>

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* --- state -------------------------------------------------------------- */

static struct {
    GtkWidget *win;
    GtkWidget *module_entry, *load_btn, *unload_btn;
    GtkWidget *slots_box;
    GtkWidget *pin_entry, *login_btn, *logout_btn;
    GtkWidget *init_box, *init_label, *init_so, *init_so2, *init_user, *init_user2;
    GtkWidget *keys_box, *label_entry, *keygen_btn, *keygen_alg, *delete_btn;
    GtkWidget *log_view, *status;
    /* What the object list shows, row for row: a row's index is its object's.
     * docs/fhsm-crypt-plan.md stage 0. */
    struct pkiops_object *objs;
    size_t n_objs;
    GtkWidget *attr_view;           /* the selected object's attributes */
    /* The slot whose token this window last listed, logged in, and found
     * empty -- or -1. Operator mode re-initialises only such a token. */
    long empty_slot;

    /* The Certificates tab. */
    GtkWidget *cert_page, *key_drop, *pem_check;
    GtkStringList *key_labels;      /* the private keys' labels; owned by key_drop */
    GtkWidget *subject_entry, *serial_spin, *root_days_spin;
    GtkWidget *ca_btn, *csr_btn, *issue_subject_entry, *san_entry, *crl_view;
    GtkWidget *profile_drop, *issue_days_spin;
    char *ca_path, *csr_path;

    /* The Revocation tab. */
    GtkWidget *rv_db_box, *rv_revoke_box, *rv_sign_box;
    GtkWidget *db_btn, *db_info, *db_list;
    GtkWidget *serial_entry, *reason_drop, *date_entry;
    GtkWidget *rv_key_drop, *rv_ca_btn, *crl_days_spin, *crl_pem_check;
    GtkWidget *req_btn, *responder_btn, *ocsp_days_spin;
    char *db_path, *rv_ca_path, *req_path, *responder_path;

    /* The Encryption tab (docs/fhsm-crypt-plan.md stage 5). */
    GtkWidget *en_key_box, *en_key_drop, *en_cert_btn, *en_dec_btn;
    GtkStringList *enc_labels;      /* AES keys and rsa-oaep pairs, by label */
    char *en_data_path, *en_cert_path;

    /* The Signing tab. */
    GtkWidget *sg_data_box, *sg_key_box, *sg_cmsv_btn;
    GtkWidget *sg_key_drop;
    char *sg_data_path, *sg_cert_path;

    /* Operator mode: the tabs it shows and hides, and the CA it works for. */
    int operator_mode;
    GtkWidget *page_certs, *page_revocation, *page_op_ca, *page_op_issue, *page_op_revoke;
    GtkWidget *op_key_drop, *op_ca_btn, *op_db_btn, *op_crl_btn, *op_urls_view;
    GtkWidget *op_crl_status, *op_issue_banner, *op_ca_signing_box;
    GtkWidget *op_new_label, *op_new_subject, *op_new_days, *op_new_alg;
    GtkWidget *op_csr_btn, *op_subject, *op_san, *op_profile, *op_days;
    GtkWidget *op_serial, *op_reason, *op_crl_days;
    char *op_ca_path, *op_db_path, *op_crl_path, *op_csr_path;

    /* Expert mode (docs/fhsm-gui-expert-plan.md). Its sessions are its own,
     * apart from the Token tab's single one. */
    GtkWidget *page_x_module, *page_x_sessions;
    GtkWidget *x_module_box, *x_module_view, *x_mech_view, *x_mech_slot;
    GtkWidget *x_sess_box, *x_sess_slot, *x_sess_rw, *x_sess_list;
    GtkWidget *x_user_type, *x_pin;
    GtkWidget *x_old_pin, *x_new_pin, *x_new_pin2, *x_init_pin, *x_init_pin2;
    GtkStringList *x_slot_names;    /* held here and by both slot drop-downs */
    pkiops_handle *x_slot_ids; size_t n_x_slots;
    pkiops_handle x_sess[64]; size_t n_x_sess;
    /* Expert mode, stage 2: the Objects tab. */
    GtkWidget *page_x_objects, *x_obj_box, *x_obj_session, *x_find_view, *x_obj_list;
    GtkWidget *x_secrets, *x_obj_attrs, *x_edit_view;
    pkiops_handle *x_objs; size_t n_x_objs;
    char *x_last_find;              /* the template of the last search */
    int x_quiet;                    /* a row selected by the program, not a person */
    /* Expert mode, stage 3: the Operations tab. Rows by XR_* bit. */
    GtkWidget *page_x_ops, *x_op_box, *x_op_session, *x_op_drop, *x_op_mech, *x_op_help;
    GtkWidget *x_op_params, *x_op_key, *x_op_key2, *x_op_data, *x_op_sig, *x_op_tmpl;
    GtkWidget *x_op_tmpl2, *x_op_chunk, *x_op_rand, *x_op_result;
    GtkWidget *x_op_lbl[10], *x_op_fld[10];
    uint8_t *x_op_out; size_t x_op_out_len;     /* the last output, wiped when replaced */
    /* Expert mode, stage 4: the Import / export tab. */
    GtkWidget *page_x_io, *x_io_box, *x_io_session, *x_io_kind, *x_io_file, *x_io_pass;
    GtkWidget *x_io_pass_lbl, *x_io_label, *x_io_id, *x_io_token, *x_io_sens, *x_io_extr;
    GtkWidget *x_io_obj, *x_io_pem, *x_io_result;
    char *x_io_path;

    int loaded, logged_in, busy;
    int closing;                    /* the widgets are going: touch none */
    struct pkiops_slot *slots;
    size_t n_slots;
    long selected;                  /* index into slots, or -1 */
    pkiops_handle session;
} A = { .selected = -1, .empty_slot = -1 };

/* --- the call log ------------------------------------------------------- */

/* The standard names from tools/p11_names.c; FreeHSM's vendor codes here,
 * since they mean nothing for another module's. */
static const char *rv_name(unsigned long rv) {
    const char *nm = p11_ckr_name(rv);
    if (nm) return nm;
    switch (rv) {
    case 0x80000001UL: return "vendor: self-test (KAT) failed";
    case 0x80000002UL: return "vendor: integrity self-test failed";
    case 0x80000003UL: return "vendor: not approved in this mode";
    case 0x80000004UL: return "vendor: PIN throttled";
    case 0x80000007UL: return "vendor: secure heap exhausted";
    case 0x80000009UL: return "vendor: crypto provider unavailable";
    default:           return NULL;
    }
}

/* One record, copied off the worker thread. */
struct logline { char text[1024]; };   /* generous: a %.1f of a double is unbounded to the compiler */

static gboolean append_log(gpointer data) {
    struct logline *l = data;
    if (A.closing) { g_free(l); return G_SOURCE_REMOVE; }
    GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(A.log_view));
    GtkTextIter end;
    gtk_text_buffer_get_end_iter(b, &end);
    gtk_text_buffer_insert(b, &end, l->text, -1);
    gtk_text_buffer_get_end_iter(b, &end);
    GtkTextMark *m = gtk_text_buffer_create_mark(b, NULL, &end, FALSE);
    gtk_text_view_scroll_mark_onscreen(GTK_TEXT_VIEW(A.log_view), m);
    gtk_text_buffer_delete_mark(b, m);
    g_free(l);
    return G_SOURCE_REMOVE;
}

/* Called by pkiops on whichever thread made the call. Formats, then hands the
 * line to the main loop; no widget is touched here. */
static void on_call(const struct pkiops_call *c, void *ctx) {
    (void)ctx;
    struct logline *l = g_new(struct logline, 1);
    /* 48, not 16: the compiler cannot know the fields are two digits, and
     * -Wformat-truncation under -Werror is right to make it say so. */
    char when[48];
    GDateTime *now = g_date_time_new_now_local();
    snprintf(when, sizeof when, "%02d:%02d:%02d.%03d",
             g_date_time_get_hour(now), g_date_time_get_minute(now),
             g_date_time_get_second(now), g_date_time_get_microsecond(now) / 1000);
    g_date_time_unref(now);
    const char *nm = rv_name(c->rv);
    char rvs[48];
    if (nm) snprintf(rvs, sizeof rvs, "%s", nm);
    else    snprintf(rvs, sizeof rvs, "0x%lx", c->rv);
    snprintf(l->text, sizeof l->text, "%s  %-20s %s%s-> %s  (%.1f ms)\n",
             when, c->fn, c->args, c->args[0] ? "  " : "", rvs, c->ms);
    g_idle_add(append_log, l);
}

/* --- status line and sensitivity ---------------------------------------- */

static void status(const char *msg) {
    gtk_label_set_text(GTK_LABEL(A.status), msg ? msg : "");
}

/* A p11_err message ends with a newline and may run over several lines; the
 * status line shows it as it is, minus the last newline. */
static void status_err(const char *what, const struct p11_err *e) {
    char buf[4200];
    snprintf(buf, sizeof buf, "%s: %s", what, e->msg);
    size_t n = strlen(buf);
    if (n && buf[n-1] == '\n') buf[n-1] = '\0';
    status(buf);
}

static void update_sensitivity(void) {
    int has_token = A.selected >= 0 && (size_t)A.selected < A.n_slots
                 && A.slots[A.selected].has_token;
    gtk_widget_set_sensitive(A.load_btn,     !A.busy && !A.loaded);
    gtk_widget_set_sensitive(A.module_entry, !A.busy && !A.loaded);
    gtk_widget_set_sensitive(A.unload_btn,   !A.busy && A.loaded);
    gtk_widget_set_sensitive(A.slots_box,    !A.busy && A.loaded && !A.logged_in);
    gtk_widget_set_sensitive(A.pin_entry,    !A.busy && has_token && !A.logged_in);
    gtk_widget_set_sensitive(A.init_box,     !A.busy && A.loaded && !A.logged_in
                                             && A.selected >= 0);
    gtk_widget_set_sensitive(A.login_btn,    !A.busy && has_token && !A.logged_in);
    gtk_widget_set_sensitive(A.logout_btn,   !A.busy && A.logged_in);
    gtk_widget_set_sensitive(A.label_entry,  !A.busy && A.logged_in);
    gtk_widget_set_sensitive(A.keygen_btn,   !A.busy && A.logged_in);
    {
        GtkListBoxRow *r = gtk_list_box_get_selected_row(GTK_LIST_BOX(A.keys_box));
        int idx = r ? gtk_list_box_row_get_index(r) : -1;
        gtk_widget_set_sensitive(A.delete_btn, !A.busy && A.logged_in
                                               && idx >= 0 && (size_t)idx < A.n_objs);
    }
    gtk_widget_set_sensitive(A.cert_page,    !A.busy && A.logged_in);
    gtk_widget_set_sensitive(A.rv_db_box,     !A.busy);
    gtk_widget_set_sensitive(A.rv_revoke_box, !A.busy && A.db_path);
    gtk_widget_set_sensitive(A.rv_sign_box,   !A.busy && A.db_path && A.logged_in);
    gtk_widget_set_sensitive(A.sg_data_box,   !A.busy);
    gtk_widget_set_sensitive(A.sg_key_box,    !A.busy && A.sg_data_path && A.logged_in);
    gtk_widget_set_sensitive(A.sg_cmsv_btn,   !A.busy && A.sg_data_path);
    gtk_widget_set_sensitive(A.en_key_box,    !A.busy && A.en_data_path && A.logged_in);
    gtk_widget_set_sensitive(A.en_cert_btn,   !A.busy && A.en_data_path && A.en_cert_path);
    gtk_widget_set_sensitive(A.en_dec_btn,    !A.busy && A.en_data_path && A.logged_in);
    gtk_widget_set_sensitive(A.page_op_ca,    !A.busy);
    gtk_widget_set_sensitive(A.op_ca_signing_box, !A.busy && A.logged_in);
    gtk_widget_set_sensitive(A.page_op_issue, !A.busy && A.logged_in);
    gtk_widget_set_sensitive(A.page_op_revoke, !A.busy && A.logged_in);
    gtk_widget_set_sensitive(A.x_module_box,  !A.busy && A.loaded);
    gtk_widget_set_sensitive(A.x_sess_box,    !A.busy && A.loaded);
    gtk_widget_set_sensitive(A.x_obj_box,     !A.busy && A.loaded);
    gtk_widget_set_sensitive(A.x_op_box,      !A.busy && A.loaded);
    gtk_widget_set_sensitive(A.x_io_box,      !A.busy && A.loaded);
}

static void clear_list(GtkWidget *box) {
    GtkWidget *c;
    while ((c = gtk_widget_get_first_child(box)) != NULL)
        gtk_list_box_remove(GTK_LIST_BOX(box), c);
}

static void list_add(GtkWidget *box, const char *text) {
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    /* A long row is cut with an ellipsis, and given whole as its tooltip,
     * rather than widening the pane. */
    gtk_label_set_ellipsize(GTK_LABEL(l), PANGO_ELLIPSIZE_END);
    gtk_widget_set_tooltip_text(l, text);
    gtk_widget_set_margin_start(l, 6);
    gtk_widget_set_margin_end(l, 6);
    gtk_list_box_append(GTK_LIST_BOX(box), l);
}

/* --- jobs on the worker thread ------------------------------------------ */

enum job_kind { J_LOAD, J_UNLOAD, J_SLOTS, J_LOGIN, J_KEYS, J_KEYGEN, J_LOGOUT,
                J_CSR, J_ROOT, J_ISSUE, J_DB_LOAD, J_REVOKE, J_CRL, J_OCSP,
                J_SIGN, J_VERIFY, J_CMS_SIGN, J_CMS_VERIFY,
                J_NEW_CA, J_REVOKE_PUBLISH, J_TOKEN_INIT, J_DELETE, J_ATTRS,
                J_ENCRYPT, J_ENC_CERT, J_DECRYPT,
                /* expert mode */
                J_X_MODULE, J_X_MECHS, J_X_REFRESH, J_X_OPEN, J_X_LOGIN, J_X_LOGOUT,
                J_X_CLOSE, J_X_CLOSE_ALL, J_X_SET_PIN, J_X_INIT_PIN,
                J_X_FIND, J_X_ATTRS, J_X_SIZE, J_X_SET_ATTR, J_X_COPY, J_X_CREATE,
                J_X_DESTROY, J_X_OP, J_X_IMPORT, J_X_EXPORT };

struct job {
    enum job_kind kind;
    char *module, *label;
    pkiops_handle slot, session;
    uint8_t *pin; size_t pin_len;
    uint8_t *so_pin; size_t so_pin_len;     /* J_TOKEN_INIT only */
    /* requests and issuance */
    char *subject, *san, *ca_path, *csr_path, *out_path;
    char **crl_urls;                /* NULL-terminated; NULL for none */
    int pem, days, profile;
    long serial;
    /* revocation */
    char *db_path, *serial_hex, *date, *req_path, *responder_path;
    int reason;                     /* RFC 5280 code, or -1 for none */
    /* signing: the data, and the signature, CMS or certificate read with it */
    char *data_path, *in_path, *cert_path;
    int operator_mode;              /* apply operator mode's refusals */
    int alg;                        /* enum pkiops_alg, for a key pair */
    int skey;                       /* enum pkiops_skey for a secret key, or -1 */
    /* results */
    int rc;
    struct p11_err e;
    struct pkiops_slot *slots; size_t n_slots;
    struct pkiops_key  *keys;  size_t n_keys;
    struct pkiops_object *objs; size_t n_objs;
    pkiops_handle *del; size_t n_del;   /* J_DELETE: what was ticked */
    size_t n_deleted;                   /* J_DELETE: how many went */
    pkiops_handle object;               /* J_ATTRS: the object described */
    char used[65];                      /* J_DECRYPT: the key that opened it */
    struct pkiops_attr *attrs; size_t n_attrs;
    int pop_valid;
    size_t out_len;
    fhsm_rev_db_t db; int have_db;  /* the database as the job left it */
    int already; char already_date[16];
    fhsm_ocsp_stats_t stats;
    int verdict;                    /* 1 matches, 0 does not, -1 unreadable CMS */
    /* expert mode */
    char *text;                     /* J_X_MODULE, J_X_MECHS: what to show */
    int rw;                         /* J_X_OPEN */
    unsigned long user_type;        /* J_X_LOGIN: CKU_* */
    uint8_t *new_pin; size_t new_pin_len;   /* J_X_SET_PIN, J_X_INIT_PIN */
    pkiops_handle target;           /* the session acted on */
    pkiops_handle *xs; size_t n_xs; /* expert sessions, in and out */
    char **x_rows; int *x_alive;    /* each one's C_GetSessionInfo, as text */
    /* expert mode, stage 2 */
    struct p11_tmpl tmpl;           /* to set, copy with, or create from */
    struct p11_tmpl find_tmpl;      /* the search, run again after a change */
    int secrets;                    /* read a key's secret values */
    pkiops_handle new_object;       /* J_X_COPY, J_X_CREATE */
    pkiops_handle shown;            /* the object whose attributes came back */
    unsigned long size;             /* J_X_SIZE */
    pkiops_handle *found; size_t n_found;
    char **found_rows;              /* NULL when the search did not run */
    char *attr_text;                /* may hold a secret: wiped when freed */
    /* expert mode, stage 3 (J_X_OP): the key is `object` */
    int x_op;                       /* XO_* */
    struct p11_mech mech;
    pkiops_handle key2;             /* the key to wrap */
    uint8_t *data, *sig;            /* typed: wiped when freed */
    size_t data_len, sig_len;
    struct p11_tmpl tmpl2;          /* the private key's template */
    size_t chunk, rand_len;
    uint8_t *xout; size_t xout_len; /* what came out: wiped when freed */
    pkiops_handle new2;             /* the private key of a pair */
    /* expert mode, stage 4: the file is in_path or out_path, the password
     * `pin`, the label `label`, the object exported `object` */
    int x_io;                       /* XI_P12, XI_CERT, XI_PUB */
    uint8_t *xid; size_t xid_len;   /* CKA_ID typed; none: the key's SHA-1 */
    int x_token, x_sens, x_extr;
    struct pkiops_import_result xres;
    const char *pem_label;
};

static void job_free(gpointer p) {
    struct job *j = p;
    if (j->pin) { OPENSSL_cleanse(j->pin, j->pin_len); g_free(j->pin); }
    if (j->so_pin) { OPENSSL_cleanse(j->so_pin, j->so_pin_len); g_free(j->so_pin); }
    if (j->new_pin) { OPENSSL_cleanse(j->new_pin, j->new_pin_len); g_free(j->new_pin); }
    g_free(j->text);
    g_free(j->xs);
    g_strfreev(j->x_rows);
    g_free(j->x_alive);
    p11_tmpl_free(&j->tmpl);
    p11_tmpl_free(&j->find_tmpl);
    free(j->found);
    g_strfreev(j->found_rows);
    if (j->attr_text) { OPENSSL_cleanse(j->attr_text, strlen(j->attr_text)); g_free(j->attr_text); }
    g_free(j->module);
    p11_mech_free(&j->mech);
    p11_tmpl_free(&j->tmpl2);
    if (j->data) { OPENSSL_cleanse(j->data, j->data_len); free(j->data); }
    if (j->sig)  { OPENSSL_cleanse(j->sig, j->sig_len); free(j->sig); }
    if (j->xout) { OPENSSL_cleanse(j->xout, j->xout_len); free(j->xout); }
    free(j->xid);
    g_free(j->label);
    g_free(j->subject);
    g_free(j->san);
    g_free(j->ca_path);
    g_free(j->csr_path);
    g_free(j->out_path);
    g_strfreev(j->crl_urls);
    g_free(j->db_path);
    g_free(j->serial_hex);
    g_free(j->date);
    g_free(j->req_path);
    g_free(j->responder_path);
    g_free(j->data_path);
    g_free(j->in_path);
    g_free(j->cert_path);
    if (j->have_db) fhsm_rev_db_free(&j->db);
    free(j->slots);
    free(j->keys);
    free(j->objs);
    g_free(j->del);
    free(j->attrs);
    g_free(j);
}

/* --- files, on the worker thread ----------------------------------------- */

/* What the tools allow for a certificate or a request, and for what they
 * write: the same buffers fhsm-csr and fhsm-ca use. */
#define IN_MAX  262144
#define DER_MAX 32768

G_GNUC_PRINTF(3, 4)
static int err_set(struct p11_err *e, int code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(e->msg, sizeof e->msg, fmt, ap);
    va_end(ap);
    e->code = code;
    return code;
}

/* A certificate or a request, DER or PEM -- as fhsm-ca reads them: an
 * operator who received a PEM request should not have to convert it. The DER
 * is in a g_malloc'd buffer the caller frees. */
static int read_der(const char *path, uint8_t **out, size_t *n, struct p11_err *e) {
    gchar *buf = NULL; gsize len = 0; GError *ge = NULL;
    if (!g_file_get_contents(path, &buf, &len, &ge)) {
        err_set(e, 2, "cannot read %s: %s\n", path, ge->message);
        g_error_free(ge);
        return 2;
    }
    if (len == 0 || len > IN_MAX) {
        g_free(buf);
        return err_set(e, 2, "%s is %s\n", path, len ? "too large" : "empty");
    }
    if (len > 11 && memcmp(buf, "-----BEGIN ", 11) == 0) {
        BIO *b = BIO_new_mem_buf(buf, (int)len);
        char *nm = NULL, *hdr = NULL; unsigned char *data = NULL; long dl = 0;
        int ok = b && PEM_read_bio(b, &nm, &hdr, &data, &dl) == 1 && dl > 0;
        BIO_free(b);
        g_free(buf);
        if (ok) { *out = g_memdup2(data, (gsize)dl); *n = (size_t)dl; }
        OPENSSL_free(nm); OPENSSL_free(hdr); OPENSSL_free(data);
        return ok ? 0 : err_set(e, 2, "%s looks like PEM but did not parse\n", path);
    }
    *out = (uint8_t *)buf;
    *n = len;
    return 0;
}

/* Written whole or not at all: g_file_set_contents writes a temporary file and
 * renames it into place. A published CRL is read by a web server while the
 * operator replaces it, and a reader must see the old list or the new one,
 * never half of either. */
static int write_out(const char *path, const uint8_t *der, size_t n, int pem,
                     const char *pem_label, struct p11_err *e) {
    const char *bytes = (const char *)der;
    gsize len = n;
    BIO *b = NULL;
    if (pem) {
        char *p = NULL;
        b = BIO_new(BIO_s_mem());
        if (!b || PEM_write_bio(b, pem_label, "", der, (long)n) <= 0) {
            BIO_free(b);
            return err_set(e, 2, "encoding %s as PEM failed\n", path);
        }
        long l = BIO_get_mem_data(b, &p);
        bytes = p;
        len = (gsize)l;
    }
    GError *ge = NULL;
    int ok = g_file_set_contents(path, bytes, (gssize)len, &ge);
    BIO_free(b);
    if (!ok) {
        err_set(e, 2, "cannot write %s: %s\n", path, ge->message);
        g_error_free(ge);
        return 2;
    }
    return 0;
}

/* Operator mode refuses a key label already on the token: two objects under
 * one label make every later "the key called X" ambiguous, and pkiops refuses
 * to sign with an ambiguous label -- after the second key exists. Checked on
 * the token itself, not on the list the window last showed. */
static int label_in_use(pkiops_handle s, const char *label, struct p11_err *e) {
    /* Every key, secret keys included: an AES key and a key pair under one
     * label are as ambiguous as two key pairs. */
    struct pkiops_object *k = NULL; size_t n = 0;
    int rc = pkiops_objects(s, PKIOPS_OBJS_KEYS, &k, &n, e);
    if (rc) return rc;
    int used = 0;
    for (size_t i = 0; i < n; i++) if (!strcmp(k[i].label, label)) used = 1;
    free(k);
    return used ? err_set(e, 3, "the label \"%s\" is already on this token. Operator "
                                "mode refuses a second key under it: every later use of "
                                "the label would be ambiguous.\n", label) : 0;
}

/* A certificate's serial in hex, as `openssl x509 -serial` prints it -- the
 * form an operator compares against. g_malloc'd, or NULL if it does not
 * parse. */
static char *cert_serial_hex(const uint8_t *der, size_t n) {
    const unsigned char *p = der;
    X509 *x = d2i_X509(NULL, &p, (long)n);
    if (!x) return NULL;
    BIGNUM *bn = ASN1_INTEGER_to_BN(X509_get0_serialNumber(x), NULL);
    char *hex = bn ? BN_bn2hex(bn) : NULL;
    char *out = hex ? g_strdup(hex) : NULL;
    OPENSSL_free(hex);
    BN_free(bn);
    X509_free(x);
    return out;
}

/* The revocation database, with the library's diagnostic as the message. */
static int db_load_e(const char *path, fhsm_rev_db_t *d, struct p11_err *e) {
    char err[FHSM_REV_ERR_MAX] = "";
    int rc = fhsm_rev_db_load(path, d, err, sizeof err);
    return rc == FHSM_REV_OK ? 0 : err_set(e, rc, "%s", err);
}

static int db_save_e(const char *path, const fhsm_rev_db_t *d, struct p11_err *e) {
    char err[FHSM_REV_ERR_MAX] = "";
    int rc = fhsm_rev_db_save(path, d, err, sizeof err);
    return rc == FHSM_REV_OK ? 0 : err_set(e, rc, "%s", err);
}

/* fhsm-ca revoke, minus the command line. */
static void run_revoke(struct job *j) {
    fhsm_rev_entry_t en;
    memset(&en, 0, sizeof en);
    if (!fhsm_rev_hex_to_bytes(j->serial_hex, en.serial, sizeof en.serial, &en.serial_len)) {
        j->rc = err_set(&j->e, 2,
            "the serial must be an even number of hex digits, exactly as the\n"
            "certificate carries it. openssl x509 -noout -serial prints it in that form.\n");
        return;
    }
    en.reason = j->reason;
    if (j->date) {
        int64_t t = 0;
        if (strlen(j->date) != 15 || !fhsm_rev_date_to_time(j->date, &t)) {
            j->rc = err_set(&j->e, 2, "the date must be YYYYMMDDHHMMSSZ, in UTC.\n");
            return;
        }
        memcpy(en.date, j->date, 15);
        en.date[15] = '\0';
    } else if (!fhsm_rev_time_to_date((int64_t)time(NULL), en.date)) {
        j->rc = err_set(&j->e, 2, "unrepresentable date\n");
        return;
    }

    if ((j->rc = db_load_e(j->db_path, &j->db, &j->e)) != 0) return;
    j->have_db = 1;
    /* Already there: say so and change nothing -- re-revoking would duplicate
     * the entry in every future list or move its date. */
    const fhsm_rev_entry_t *had = fhsm_rev_db_find(&j->db, en.serial, en.serial_len);
    if (had) {
        j->already = 1;
        memcpy(j->already_date, had->date, sizeof j->already_date);
        return;
    }
    char err[FHSM_REV_ERR_MAX] = "";
    int rc = fhsm_rev_db_add(&j->db, &en, err, sizeof err);
    if (rc != FHSM_REV_OK) { j->rc = err_set(&j->e, rc, "%s", err); return; }
    j->rc = db_save_e(j->db_path, &j->db, &j->e);
}

/* fhsm-ca crl, in its order: the number advances, the list is signed, the
 * database is saved, and only then is the list written. A failure after the
 * save leaves a number consumed and nothing published -- a gap, which is
 * harmless; the other order could publish two lists under one number. */
static void run_crl(struct job *j) {
    uint8_t *ca = NULL; size_t ca_len = 0;
    if ((j->rc = read_der(j->ca_path, &ca, &ca_len, &j->e)) != 0) return;
    if ((j->rc = db_load_e(j->db_path, &j->db, &j->e)) != 0) { g_free(ca); return; }
    j->have_db = 1;
    j->db.crl_number++;
    uint8_t *der = NULL; size_t n = 0;
    j->rc = pkiops_crl(j->session, j->label, ca, ca_len, &j->db, j->days, &der, &n, &j->e);
    g_free(ca);
    if (!j->rc) j->rc = db_save_e(j->db_path, &j->db, &j->e);
    if (!j->rc) j->rc = write_out(j->out_path, der, n, j->pem, "X509 CRL", &j->e);
    j->out_len = n;
    free(der);
}

/* fhsm-token init, minus the command line: the PIN lengths checked against
 * the bounds the token itself advertises, then C_InitToken and the user PIN.
 * Both PINs are wiped as soon as the module has answered. */
static void run_token_init(struct job *j) {
    struct pkiops_token_info ti;
    struct p11_err ignored;
    unsigned long lo = 4, hi = 64;
    if (pkiops_token_info(j->slot, &ti, &ignored) == 0 && ti.min_pin && ti.min_pin <= ti.max_pin) {
        lo = ti.min_pin;
        hi = ti.max_pin;
    }
    int bad_so   = j->so_pin_len < lo || j->so_pin_len > hi;
    int bad_user = j->pin_len    < lo || j->pin_len    > hi;
    const char *which = bad_so && bad_user ? "the SO PIN and the user PIN are"
                      : bad_so             ? "the SO PIN is"
                      : bad_user           ? "the user PIN is" : NULL;
    if (which)
        j->rc = err_set(&j->e, 1, "%s outside the token's accepted length (%lu..%lu "
                        "characters). Nothing was changed.\n", which, lo, hi);
    else
        j->rc = pkiops_token_init(j->slot, j->so_pin, j->so_pin_len, j->pin, j->pin_len,
                                  j->label, &j->e);
    OPENSSL_cleanse(j->so_pin, j->so_pin_len);
    OPENSSL_cleanse(j->pin, j->pin_len);
    if (!j->rc) j->rc = pkiops_slots(&j->slots, &j->n_slots, &j->e);
}

/* --- signing, on the worker thread -------------------------------------- */

#define CHUNK (1u << 20)        /* fhsm-sign's block: 1 MiB */

enum feed { FEED_SIGN, FEED_VERIFY, FEED_HASH };

/* The whole file, in blocks, to the module or to the hash -- one function for
 * all three, as in fhsm-sign, so signing and verifying cannot disagree about
 * what they consumed. Nothing holds the file whole. */
static int feed_file(const char *path, enum feed how, pkiops_handle s,
                     struct pkiops_hash *h, struct p11_err *e) {
    FILE *f = fopen(path, "rb");
    if (!f) return err_set(e, 2, "cannot read %s: %s\n", path, g_strerror(errno));
    uint8_t *buf = g_malloc(CHUNK);
    int rc = 0;
    for (;;) {
        size_t n = fread(buf, 1, CHUNK, f);
        if (n) {
            rc = how == FEED_SIGN   ? pkiops_sign_update(s, buf, n, e)
               : how == FEED_VERIFY ? pkiops_verify_update(s, buf, n, e)
               :                      pkiops_hash_update(h, buf, n, e);
            if (rc) break;
        }
        if (n < CHUNK) {
            if (ferror(f)) rc = err_set(e, 2, "reading %s failed\n", path);
            break;
        }
    }
    g_free(buf);
    fclose(f);
    return rc;
}

/* A file's digest under `name` -- SHA256, SHA384 or SHA512 -- for CMS. */
static int hash_file(const char *path, const char *name, uint8_t out[64], size_t *out_len,
                     struct p11_err *e) {
    struct pkiops_hash *h = pkiops_hash_begin(name, e);
    if (!h) return e->code ? e->code : 2;
    int rc = feed_file(path, FEED_HASH, 0, h, e);
    /* Ended either way: the context is freed by the end call. */
    struct p11_err ignored;
    int end = pkiops_hash_end(h, out, out_len, rc ? &ignored : e);
    return rc ? rc : end;
}

static void run_sign(struct job *j) {
    if ((j->rc = pkiops_sign_begin(j->session, j->label, &j->e)) != 0) return;
    j->rc = feed_file(j->data_path, FEED_SIGN, j->session, NULL, &j->e);
    /* The operation is ended even when reading failed: the session outlives
     * this job here, unlike in fhsm-sign, and an operation left active would
     * refuse the next C_SignInit. */
    uint8_t *sig = NULL; size_t n = 0;
    struct p11_err ignored;
    int end = pkiops_sign_end(j->session, &sig, &n, j->rc ? &ignored : &j->e);
    if (!j->rc) j->rc = end;
    if (!j->rc) j->rc = write_out(j->out_path, sig, n, 0, NULL, &j->e);
    j->out_len = n;
    free(sig);
}

static void run_verify(struct job *j) {
    /* The signature first: a missing or oversized one fails before any data
     * is read. 64 KiB, as in fhsm-sign: larger than any signature it makes. */
    gchar *sig = NULL; gsize n = 0; GError *ge = NULL;
    if (!g_file_get_contents(j->in_path, &sig, &n, &ge)) {
        j->rc = err_set(&j->e, 2, "cannot read %s: %s\n", j->in_path, ge->message);
        g_error_free(ge);
        return;
    }
    if (n == 0 || n > 65536) {
        j->rc = err_set(&j->e, 2, n ? "%s is larger than any signature this tool produces\n"
                                    : "%s is empty\n", j->in_path);
        g_free(sig);
        return;
    }
    if ((j->rc = pkiops_verify_begin(j->session, j->label, &j->e)) == 0) {
        j->rc = feed_file(j->data_path, FEED_VERIFY, j->session, NULL, &j->e);
        /* Ended either way, for the same reason as signing. */
        struct p11_err ignored;
        int end = pkiops_verify_end(j->session, (const uint8_t *)sig, n, &j->verdict,
                                    j->rc ? &ignored : &j->e);
        if (!j->rc) j->rc = end;
    }
    g_free(sig);
}

static void run_cms_sign(struct job *j) {
    uint8_t *cert = NULL; size_t cert_len = 0, n = 262144;
    uint8_t dg[64]; size_t dl = 0;
    /* The digest is the key's: its algorithm's own hash where it has one. */
    enum pkiops_alg a;
    if ((j->rc = pkiops_key_alg(j->session, j->label, &a, &j->e)) != 0) return;
    if ((j->rc = read_der(j->cert_path, &cert, &cert_len, &j->e)) != 0) return;
    if ((j->rc = hash_file(j->data_path, pkiops_alg_digest(a), dg, &dl, &j->e)) == 0) {
        uint8_t *der = g_malloc(n);
        j->rc = pkiops_cms_sign(j->session, j->label, cert, cert_len, dg, dl, der, &n, &j->e);
        if (!j->rc) j->rc = write_out(j->out_path, der, n, 0, NULL, &j->e);
        j->out_len = n;
        g_free(der);
    }
    g_free(cert);
}

/* No module, no PIN: the signer's certificate is inside the CMS. */
static void run_cms_verify(struct job *j) {
    uint8_t *cms = NULL; size_t cms_len = 0;
    uint8_t dg[64]; size_t dl = 0;
    if ((j->rc = read_der(j->in_path, &cms, &cms_len, &j->e)) != 0) return;
    /* The structure names its digest. One it cannot name is hashed with
     * SHA-512 and reaches the verdict "not a CMS this can read". */
    const char *dn = NULL;
    if (pkiops_cms_digest(cms, cms_len, &dn)) dn = "SHA512";
    if ((j->rc = hash_file(j->data_path, dn, dg, &dl, &j->e)) == 0)
        j->rc = pkiops_cms_verify(cms, cms_len, dg, dl, &j->verdict, &j->e);
    g_free(cms);
}

/* fhsm-ca ocsp-respond: the CA answers, or a delegate it issued. */
static void run_ocsp(struct job *j) {
    uint8_t *ca = NULL, *rcert = NULL, *req = NULL;
    size_t ca_len = 0, rcert_len = 0, req_len = 0;
    j->rc = read_der(j->ca_path, &ca, &ca_len, &j->e);
    /* Parsed before the delegation check, which reads its subject: fhsm-ca
     * once reached X509_get_subject_name(NULL) that way. */
    if (!j->rc) {
        const unsigned char *p = ca;
        X509 *t = d2i_X509(NULL, &p, (long)ca_len);
        if (!t) j->rc = err_set(&j->e, 2, "the CA certificate is not a certificate.\n");
        X509_free(t);
    }
    if (!j->rc && j->responder_path) {
        j->rc = read_der(j->responder_path, &rcert, &rcert_len, &j->e);
        if (!j->rc) {
            char err[FHSM_REV_ERR_MAX] = "";
            int rc = fhsm_ocsp_check_responder(rcert, rcert_len, ca, ca_len,
                                               j->responder_path, j->ca_path,
                                               err, sizeof err);
            if (rc != FHSM_REV_OK) j->rc = err_set(&j->e, rc, "%s", err);
        }
    }
    if (!j->rc) j->rc = read_der(j->req_path, &req, &req_len, &j->e);
    if (!j->rc) { j->rc = db_load_e(j->db_path, &j->db, &j->e); j->have_db = !j->rc; }
    if (!j->rc) {
        uint8_t *resp = NULL; size_t rn = 0;
        j->rc = pkiops_ocsp(j->session, j->label, req, req_len, ca, ca_len,
                            rcert ? rcert : ca, rcert ? rcert_len : ca_len,
                            &j->db, j->days, j->req_path, &resp, &rn, &j->stats, &j->e);
        if (!j->rc) j->rc = write_out(j->out_path, resp, rn, 0, NULL, &j->e);
        free(resp);
    }
    g_free(ca);
    g_free(rcert);
    g_free(req);
}

/* The keys, for the drop-downs that sign and their algorithms, and every
 * object, for the list on the Token tab. Read together wherever either was,
 * so the two cannot describe different moments of the token. */
static int list_objects(struct job *j, struct p11_err *e) {
    int rc = pkiops_keys(j->session, &j->keys, &j->n_keys, e);
    if (!rc) rc = pkiops_objects(j->session, PKIOPS_OBJS_ALL, &j->objs, &j->n_objs, e);
    return rc;
}

/* --- expert mode, on the worker thread (docs/fhsm-gui-expert-plan.md) ----
 *
 * What the module answers, turned into text here, where the calls are made:
 * the main thread only sets it into a label. A call that fails is a line of
 * the text, saying which CKR_* it returned -- in expert mode a refusal is an
 * answer like any other.
 * ------------------------------------------------------------------------- */

G_GNUC_PRINTF(3, 4)
static void x_line(GString *g, const char *name, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    g_string_append_printf(g, "  %-22s ", name);
    g_string_append_vprintf(g, fmt, ap);
    g_string_append_c(g, '\n');
    va_end(ap);
}

/* A p11_err message on one line of the text. */
static void x_err(GString *g, const char *what, const struct p11_err *e) {
    size_t n = strlen(e->msg);
    while (n && e->msg[n-1] == '\n') n--;
    g_string_append_printf(g, "  %-22s %.*s\n", what, (int)n, e->msg);
}

/* CK_UNAVAILABLE_INFORMATION and CK_EFFECTIVELY_INFINITE, by name. */
static const char *x_count(char buf[32], unsigned long v, int is_max) {
    if (v == ~0UL) return "unavailable";
    if (is_max && v == 0) return "no limit";
    snprintf(buf, 32, "%lu", v);
    return buf;
}

static void run_x_module(struct job *j) {
    GString *g = g_string_new(NULL);
    struct p11_err le;
    char fl[512], a[32], b[32], c[32], d[32];

    g_string_append(g, "Module (C_GetInfo)\n");
    struct pkiops_module_info mi;
    if (pkiops_module_info(&mi, &le) == 0) {
        x_line(g, "Cryptoki version", "%u.%u", mi.cryptoki_major, mi.cryptoki_minor);
        x_line(g, "Manufacturer", "%s", mi.manufacturer);
        x_line(g, "Library", "%s", mi.description);
        x_line(g, "Library version", "%u.%u", mi.library_major, mi.library_minor);
        x_line(g, "Flags", "%s", p11_flags_text(P11_FLAGS_INFO, mi.flags, fl, sizeof fl));
    } else {
        x_err(g, "C_GetInfo", &le);
    }

    j->rc = pkiops_slots(&j->slots, &j->n_slots, &j->e);
    if (j->rc) x_err(g, "C_GetSlotList", &j->e);
    for (size_t i = 0; i < j->n_slots; i++) {
        pkiops_handle id = j->slots[i].id;
        g_string_append_printf(g, "\nSlot %lu (C_GetSlotInfo)\n", (unsigned long)id);
        struct pkiops_slot_info si;
        if (pkiops_slot_info(id, &si, &le) == 0) {
            x_line(g, "Description", "%s", si.description);
            x_line(g, "Manufacturer", "%s", si.manufacturer);
            x_line(g, "Flags", "%s", p11_flags_text(P11_FLAGS_SLOT, si.flags, fl, sizeof fl));
            x_line(g, "Hardware, firmware", "%u.%u, %u.%u",
                   si.hw_major, si.hw_minor, si.fw_major, si.fw_minor);
        } else {
            x_err(g, "C_GetSlotInfo", &le);
        }
        if (!j->slots[i].has_token) { g_string_append(g, "  no token\n"); continue; }
        g_string_append_printf(g, "  Token (C_GetTokenInfo)\n");
        struct pkiops_token_details td;
        if (pkiops_token_details(id, &td, &le) != 0) { x_err(g, "C_GetTokenInfo", &le); continue; }
        x_line(g, "  Label", "%s", td.label);
        x_line(g, "  Manufacturer", "%s", td.manufacturer);
        x_line(g, "  Model, serial", "%s, %s", td.model, td.serial);
        x_line(g, "  Flags", "%s", p11_flags_text(P11_FLAGS_TOKEN, td.flags, fl, sizeof fl));
        x_line(g, "  Sessions", "%s open of %s",
               x_count(a, td.sessions, 0), x_count(b, td.max_sessions, 1));
        x_line(g, "  Read-write sessions", "%s open of %s",
               x_count(c, td.rw_sessions, 0), x_count(d, td.max_rw_sessions, 1));
        x_line(g, "  PIN length", "%lu to %lu", td.min_pin, td.max_pin);
        x_line(g, "  Public memory", "%s free of %s",
               x_count(a, td.free_public, 0), x_count(b, td.total_public, 1));
        x_line(g, "  Private memory", "%s free of %s",
               x_count(c, td.free_private, 0), x_count(d, td.total_private, 1));
        x_line(g, "  Hardware, firmware", "%u.%u, %u.%u",
               td.hw_major, td.hw_minor, td.fw_major, td.fw_minor);
        if (td.flags & 0x40UL)      /* CKF_CLOCK_ON_TOKEN */
            x_line(g, "  Clock (UTC)", "%s", td.utc_time);
    }
    j->text = g_string_free(g, FALSE);
}

static void run_x_mechs(struct job *j) {
    struct pkiops_mechanism *m = NULL;
    size_t n = 0;
    j->rc = pkiops_mechanisms(j->slot, &m, &n, &j->e);
    if (j->rc) return;
    GString *g = g_string_new(NULL);
    g_string_append_printf(g, "Slot %lu: %zu mechanisms (C_GetMechanismList, "
                           "then C_GetMechanismInfo for each)\n"
                           "Key sizes are in bits or bytes, as the standard counts "
                           "for each mechanism.\n\n", (unsigned long)j->slot, n);
    for (size_t i = 0; i < n; i++) {
        const char *nm = p11_ckm_name(m[i].type);
        char fl[512];
        if (m[i].info_rv) {
            const char *r = p11_ckr_name(m[i].info_rv);
            g_string_append_printf(g, "%-36s 0x%08lx  C_GetMechanismInfo: %s (0x%lx)\n",
                                   nm ? nm : "(no standard name)", m[i].type,
                                   r ? r : "?", m[i].info_rv);
            continue;
        }
        g_string_append_printf(g, "%-36s 0x%08lx  %5lu..%-6lu %s\n",
                               nm ? nm : "(no standard name)", m[i].type,
                               m[i].min_key, m[i].max_key,
                               p11_flags_text(P11_FLAGS_MECHANISM, m[i].flags, fl, sizeof fl));
    }
    free(m);
    j->text = g_string_free(g, FALSE);
}

/* Each expert session's C_GetSessionInfo, as one line. A session the module
 * no longer knows -- closed here, by C_CloseAllSessions, or by the module --
 * leaves the list; one it cannot describe stays, saying why. */
static void x_refresh(struct job *j) {
    j->x_rows = g_new0(char *, j->n_xs + 1);
    j->x_alive = g_new0(int, j->n_xs + 1);
    for (size_t i = 0; i < j->n_xs; i++) {
        struct pkiops_session_info si;
        struct p11_err le;
        if (pkiops_session_info(j->xs[i], &si, &le) == 0) {
            char fl[256];
            const char *st = p11_cks_name(si.state);
            j->x_alive[i] = 1;
            if (si.device_error)
                j->x_rows[i] = g_strdup_printf("session %lu   slot %lu   %s   %s   device error 0x%lx",
                    (unsigned long)j->xs[i], (unsigned long)si.slot, st ? st : "state ?",
                    p11_flags_text(P11_FLAGS_SESSION, si.flags, fl, sizeof fl), si.device_error);
            else
                j->x_rows[i] = g_strdup_printf("session %lu   slot %lu   %s   %s",
                    (unsigned long)j->xs[i], (unsigned long)si.slot, st ? st : "state ?",
                    p11_flags_text(P11_FLAGS_SESSION, si.flags, fl, sizeof fl));
            continue;
        }
        j->x_alive[i] = !strstr(le.msg, "CKR_SESSION_HANDLE_INVALID")
                     && !strstr(le.msg, "CKR_SESSION_CLOSED");
        size_t n = strlen(le.msg);
        while (n && le.msg[n-1] == '\n') n--;
        j->x_rows[i] = g_strdup_printf("session %lu   %.*s", (unsigned long)j->xs[i],
                                       (int)n, le.msg);
    }
}

/* --- expert mode, stage 2: objects, on the worker thread ---------------- */

#define CKR_ATTRIBUTE_TYPE_INVALID_X 0x012UL

/* One row of the object list: handle, class, key type, label. */
static char *x_object_row(pkiops_handle s, pkiops_handle h) {
    static const unsigned long types[] = { 0x000UL, 0x100UL, 0x003UL };   /* class, key type, label */
    struct pkiops_attrval *v = NULL;
    struct p11_err le;
    if (pkiops_attr_read(s, h, types, 3, &v, &le))
        return g_strdup_printf("object %lu   (unreadable)", (unsigned long)h);
    char c[64] = "", k[64] = "", l[200] = "";
    if (v[0].rv == 0) p11_attr_text(v[0].type, v[0].value, v[0].len, c, sizeof c);
    if (v[1].rv == 0) p11_attr_text(v[1].type, v[1].value, v[1].len, k, sizeof k);
    if (v[2].rv == 0) p11_attr_text(v[2].type, v[2].value, v[2].len, l, sizeof l);
    pkiops_attrvals_free(v, 3);
    return g_strdup_printf("object %lu   %s%s%s   %s", (unsigned long)h,
                           c[0] ? c : "class ?", k[0] ? "   " : "", k, l);
}

static int x_find(struct job *j, struct p11_err *e) {
    free(j->found); j->found = NULL; j->n_found = 0;
    g_strfreev(j->found_rows); j->found_rows = NULL;
    int rc = pkiops_find(j->target, &j->find_tmpl, 1000, &j->found, &j->n_found, e);
    if (rc) return rc;
    j->found_rows = g_new0(char *, j->n_found + 1);
    for (size_t i = 0; i < j->n_found; i++)
        j->found_rows[i] = x_object_row(j->target, j->found[i]);
    return 0;
}

/* Every attribute the object has, decoded. One the object does not have is
 * left out; one the module refuses says so. */
static int x_attrs(struct job *j, pkiops_handle obj, struct p11_err *e) {
    struct pkiops_attrval *v = NULL;
    size_t n = 0;
    int rc = pkiops_attr_read_all(j->target, obj, j->secrets, &v, &n, e);
    if (rc) return rc;
    GString *g = g_string_new(NULL);
    g_string_append_printf(g, "Object %lu, on session %lu\n\n", (unsigned long)obj,
                           (unsigned long)j->target);
    size_t absent = 0;
    char *val = g_malloc(4096);
    for (size_t i = 0; i < n; i++) {
        const char *nm = p11_cka_name(v[i].type);
        if (v[i].rv == CKR_ATTRIBUTE_TYPE_INVALID_X) { absent++; continue; }
        if (v[i].rv == PKIOPS_ATTR_NOT_READ) {
            g_string_append_printf(g, "%-30s (a key's secret: not read; tick Read secret values)\n", nm);
            continue;
        }
        if (v[i].rv != 0) {
            const char *r = p11_ckr_name(v[i].rv);
            g_string_append_printf(g, "%-30s %s\n", nm, r ? r : "refused");
            continue;
        }
        if (v[i].text) {
            g_string_append_printf(g, "%-30s %s\n", nm, v[i].text);
            continue;
        }
        p11_attr_text(v[i].type, v[i].value, v[i].len, val, 4096);
        g_string_append_printf(g, "%-30s %s\n", nm, v[i].len || val[0] ? val : "(empty)");
    }
    g_string_append_printf(g, "\n%zu attributes the object does not have are not shown.\n", absent);
    OPENSSL_cleanse(val, 4096);
    g_free(val);
    pkiops_attrvals_free(v, n);
    if (j->attr_text) { OPENSSL_cleanse(j->attr_text, strlen(j->attr_text)); g_free(j->attr_text); }
    j->attr_text = g_string_free(g, FALSE);
    j->shown = obj;
    return 0;
}

/* After a change: the search again, and the object it concerned. */
static void x_after(struct job *j, pkiops_handle show) {
    struct p11_err ignored;
    x_find(j, &ignored);
    if (show) x_attrs(j, show, &ignored);
}

/* --- expert mode, stage 3: operations ------------------------------------ */

enum x_opk { XO_DIGEST, XO_ENCRYPT, XO_DECRYPT, XO_SIGN, XO_VERIFY, XO_SIGN_RECOVER,
             XO_VERIFY_RECOVER, XO_WRAP, XO_UNWRAP, XO_DERIVE, XO_GENKEY, XO_GENPAIR,
             XO_RANDOM, XO_COUNT };

/* The Operations tab's rows, by bit. */
enum { XR_MECH = 1 << 0, XR_PARAMS = 1 << 1, XR_KEY = 1 << 2, XR_KEY2 = 1 << 3,
       XR_DATA = 1 << 4, XR_SIG = 1 << 5, XR_TMPL = 1 << 6, XR_TMPL2 = 1 << 7,
       XR_CHUNK = 1 << 8, XR_RAND = 1 << 9 };
#define XR_N 10

static const struct x_opdef {
    const char *menu, *call, *key, *data, *tmpl, *mech_hint;
    unsigned rows;
    int creates;                    /* makes an object: asked once */
} XOPS[XO_COUNT] = {
    { "Digest", "C_Digest", NULL, "Data", NULL, "CKM_SHA256",
      XR_MECH | XR_PARAMS | XR_DATA | XR_CHUNK, 0 },
    { "Encrypt", "C_Encrypt", "Key", "Data", NULL, "CKM_AES_GCM",
      XR_MECH | XR_PARAMS | XR_KEY | XR_DATA | XR_CHUNK, 0 },
    { "Decrypt", "C_Decrypt", "Key", "Ciphertext", NULL, "CKM_AES_GCM",
      XR_MECH | XR_PARAMS | XR_KEY | XR_DATA | XR_CHUNK, 0 },
    { "Sign", "C_Sign", "Signing key", "Data", NULL, "CKM_ECDSA_SHA256",
      XR_MECH | XR_PARAMS | XR_KEY | XR_DATA | XR_CHUNK, 0 },
    { "Verify", "C_Verify", "Verification key", "Data", NULL, "CKM_ECDSA_SHA256",
      XR_MECH | XR_PARAMS | XR_KEY | XR_DATA | XR_SIG | XR_CHUNK, 0 },
    { "Sign with recovery", "C_SignRecover", "Private key", "Data", NULL, "CKM_RSA_PKCS",
      XR_MECH | XR_PARAMS | XR_KEY | XR_DATA, 0 },
    { "Verify with recovery", "C_VerifyRecover", "Public key", NULL, NULL, "CKM_RSA_PKCS",
      XR_MECH | XR_PARAMS | XR_KEY | XR_SIG, 0 },
    { "Wrap a key", "C_WrapKey", "Wrapping key", NULL, NULL, "CKM_AES_KEY_WRAP_PAD",
      XR_MECH | XR_PARAMS | XR_KEY | XR_KEY2, 0 },
    { "Unwrap a key", "C_UnwrapKey", "Unwrapping key", "Wrapped key", "Template of the new key",
      "CKM_AES_KEY_WRAP_PAD", XR_MECH | XR_PARAMS | XR_KEY | XR_DATA | XR_TMPL, 1 },
    { "Derive a key", "C_DeriveKey", "Base key", NULL, "Template of the new key", "CKM_ECDH1_DERIVE",
      XR_MECH | XR_PARAMS | XR_KEY | XR_TMPL, 1 },
    { "Generate a key", "C_GenerateKey", NULL, NULL, "Template", "CKM_AES_KEY_GEN",
      XR_MECH | XR_PARAMS | XR_TMPL, 1 },
    { "Generate a key pair", "C_GenerateKeyPair", NULL, NULL, "Public key template",
      "CKM_EC_KEY_PAIR_GEN", XR_MECH | XR_PARAMS | XR_TMPL | XR_TMPL2, 1 },
    { "Random bytes", "C_GenerateRandom", NULL, NULL, NULL, NULL, XR_RAND, 0 },
};

static void x_run_op(struct job *j) {
    switch (j->x_op) {
    case XO_WRAP:
        j->rc = pkiops_x_wrap(j->target, &j->mech, j->object, j->key2, &j->xout, &j->xout_len, &j->e);
        break;
    case XO_UNWRAP:
        j->rc = pkiops_x_unwrap(j->target, &j->mech, j->object, j->data, j->data_len, &j->tmpl,
                                &j->new_object, &j->e);
        break;
    case XO_DERIVE:
        j->rc = pkiops_x_derive(j->target, &j->mech, j->object, &j->tmpl, &j->new_object, &j->e);
        break;
    case XO_GENKEY:
        j->rc = pkiops_x_generate_key(j->target, &j->mech, &j->tmpl, &j->new_object, &j->e);
        break;
    case XO_GENPAIR:
        j->rc = pkiops_x_generate_pair(j->target, &j->mech, &j->tmpl, &j->tmpl2, &j->new_object,
                                       &j->new2, &j->e);
        break;
    case XO_RANDOM:
        j->rc = pkiops_x_random(j->target, j->rand_len, &j->xout, &j->e);
        j->xout_len = j->rc ? 0 : j->rand_len;
        break;
    default: {
        static const enum pkiops_xop map[] = {
            PKIOPS_XOP_DIGEST, PKIOPS_XOP_ENCRYPT, PKIOPS_XOP_DECRYPT, PKIOPS_XOP_SIGN,
            PKIOPS_XOP_VERIFY, PKIOPS_XOP_SIGN_RECOVER, PKIOPS_XOP_VERIFY_RECOVER };
        if (j->x_op < 0 || j->x_op > XO_VERIFY_RECOVER) { j->rc = 1; break; }
        j->rc = pkiops_x_crypt(j->target, map[j->x_op], &j->mech, j->object, j->data, j->data_len,
                               j->sig, j->sig_len, j->chunk, &j->xout, &j->xout_len, &j->e);
        break;
    }
    }
}

/* --- expert mode, stage 4: import and export ------------------------------ */

enum { XI_P12, XI_CERT, XI_PUB };

#define X_IO_MAX (1024 * 1024)      /* a file to import: at most 1 MiB */

static void x_run_import(struct job *j) {
    gchar *buf = NULL;
    gsize len = 0;
    GError *ge = NULL;
    if (!g_file_get_contents(j->in_path, &buf, &len, &ge)) {
        j->rc = err_set(&j->e, 1, "cannot read %s: %s\n", j->in_path, ge->message);
        g_error_free(ge);
        return;
    }
    if (len > X_IO_MAX) {
        j->rc = err_set(&j->e, 1, "%s is larger than 1 MiB: not a key or a certificate\n", j->in_path);
    } else {
        struct pkiops_import_opts o = {
            .label = j->label, .id = j->xid, .id_len = j->xid_len,
            .token = j->x_token, .sensitive = j->x_sens, .extractable = j->x_extr };
        /* The password as a string, for OpenSSL; wiped with the job's copy. */
        char *pass = g_malloc0(j->pin_len + 1);
        if (j->pin_len) memcpy(pass, j->pin, j->pin_len);
        switch (j->x_io) {
        case XI_P12:
            j->rc = pkiops_x_import_p12(j->target, (const uint8_t *)buf, len, pass, &o, &j->xres, &j->e);
            break;
        case XI_CERT:
            j->rc = pkiops_x_import_cert(j->target, (const uint8_t *)buf, len, &o, &j->xres.cert, &j->e);
            break;
        default:
            j->rc = pkiops_x_import_pubkey(j->target, (const uint8_t *)buf, len, &o, &j->xres.pub,
                                           j->xres.what, sizeof j->xres.what, &j->e);
            break;
        }
        OPENSSL_cleanse(pass, j->pin_len + 1);
        g_free(pass);
    }
    /* A PKCS#12 file holds a private key, protected or not. */
    OPENSSL_cleanse(buf, len);
    g_free(buf);
}

static void x_run_export(struct job *j) {
    j->rc = pkiops_x_export(j->target, j->object, &j->xout, &j->xout_len, &j->pem_label, &j->e);
    if (!j->rc)
        j->rc = write_out(j->out_path, j->xout, j->xout_len, j->pem, j->pem_label, &j->e);
}

static void run_job(GTask *task, gpointer src, gpointer data, GCancellable *c) {
    (void)task; (void)src; (void)c;
    struct job *j = data;
    switch (j->kind) {
    case J_LOAD:
        j->rc = pkiops_load(j->module, &j->e);
        if (!j->rc) j->rc = pkiops_slots(&j->slots, &j->n_slots, &j->e);
        break;
    case J_UNLOAD:
        if (j->session) pkiops_session_close(j->session);
        pkiops_unload();
        break;
    case J_SLOTS:
        j->rc = pkiops_slots(&j->slots, &j->n_slots, &j->e);
        break;
    case J_LOGIN:
        j->rc = pkiops_session_user(j->slot, j->pin, j->pin_len, &j->session, &j->e);
        /* Wiped as soon as the module has answered, not when the job is freed. */
        OPENSSL_cleanse(j->pin, j->pin_len);
        if (!j->rc) j->rc = list_objects(j, &j->e);
        break;
    case J_KEYS:
        j->rc = list_objects(j, &j->e);
        break;
    case J_ATTRS:
        j->rc = pkiops_object_attrs(j->session, j->object, &j->attrs, &j->n_attrs, &j->e);
        break;
    case J_ENCRYPT:
        j->rc = pkiops_encrypt_file(j->session, j->label, j->data_path, j->out_path, &j->e);
        break;
    case J_ENC_CERT:
        j->rc = pkiops_encrypt_file_for_cert(j->cert_path, j->data_path, j->out_path, &j->e);
        break;
    case J_DECRYPT:
        j->rc = pkiops_decrypt_file(j->session, j->data_path, j->out_path,
                                    j->used, sizeof j->used, &j->e);
        break;
    case J_DELETE: {
        /* Stop at the first refusal: the rest was ticked together with it,
         * and the list read afterwards shows exactly what is left. */
        for (size_t i = 0; i < j->n_del; i++) {
            if ((j->rc = pkiops_destroy(j->session, j->del[i], &j->e)) != 0) break;
            j->n_deleted++;
        }
        struct p11_err ignored;
        if (list_objects(j, j->rc ? &ignored : &j->e) && !j->rc) j->rc = j->e.code;
        break;
    }
    case J_KEYGEN: {
        pkiops_handle hp = 0, hk = 0;
        if (j->operator_mode) j->rc = label_in_use(j->session, j->label, &j->e);
        if (!j->rc && j->skey >= 0)
            j->rc = pkiops_keygen_secret(j->session, j->label,
                                         (enum pkiops_skey)j->skey, &hk, &j->e);
        else if (!j->rc)
            j->rc = pkiops_keygen_alg(j->session, j->label,
                                      (enum pkiops_alg)j->alg, &hp, &hk, &j->e);
        if (!j->rc) j->rc = list_objects(j, &j->e);
        break;
    }
    case J_NEW_CA: {
        /* A key that is the CA's from birth: a label nothing else uses, the
         * pair, and the self-signed root, in that order. */
        pkiops_handle hp = 0, hk = 0;
        j->rc = label_in_use(j->session, j->label, &j->e);
        if (!j->rc) j->rc = pkiops_keygen_alg(j->session, j->label,
                                              (enum pkiops_alg)j->alg, &hp, &hk, &j->e);
        if (!j->rc) {
            size_t n = DER_MAX;
            uint8_t *der = g_malloc(n);
            j->rc = pkiops_root(j->session, j->label, j->subject, 1, j->days, der, &n, &j->e);
            if (!j->rc) j->rc = write_out(j->out_path, der, n, 1, "CERTIFICATE", &j->e);
            g_free(der);
        }
        struct p11_err ignored;
        if (list_objects(j, j->rc ? &ignored : &j->e) && !j->rc)
            j->rc = j->e.code;
        break;
    }
    case J_REVOKE_PUBLISH:
        /* Record, then publish at once: in operator mode a revocation is not
         * finished until a list says so. */
        run_revoke(j);
        if (j->rc || j->already) break;
        fhsm_rev_db_free(&j->db);
        j->have_db = 0;
        run_crl(j);
        break;
    case J_LOGOUT:
        pkiops_session_close(j->session);
        j->rc = pkiops_slots(&j->slots, &j->n_slots, &j->e);
        break;
    case J_CSR:
    case J_ROOT: {
        size_t n = DER_MAX;
        uint8_t *der = g_malloc(n);
        j->rc = j->kind == J_CSR
              ? pkiops_csr(j->session, j->label, j->subject, der, &n, &j->e)
              : pkiops_root(j->session, j->label, j->subject, j->serial, j->days,
                            der, &n, &j->e);
        if (!j->rc)
            j->rc = write_out(j->out_path, der, n, j->pem,
                              j->kind == J_CSR ? "CERTIFICATE REQUEST" : "CERTIFICATE",
                              &j->e);
        j->out_len = n;
        g_free(der);
        break;
    }
    case J_ISSUE: {
        uint8_t *ca = NULL, *csr = NULL;
        size_t ca_len = 0, csr_len = 0;
        j->rc = read_der(j->ca_path, &ca, &ca_len, &j->e);
        if (!j->rc) j->rc = read_der(j->csr_path, &csr, &csr_len, &j->e);
        if (!j->rc) {
            size_t n = DER_MAX;
            uint8_t *der = g_malloc(n);
            size_t n_urls = j->crl_urls ? g_strv_length(j->crl_urls) : 0;
            j->rc = pkiops_issue(j->session, j->label, ca, ca_len, csr, csr_len,
                                 j->subject, j->san,
                                 (const char *const *)j->crl_urls, n_urls,
                                 (fhsm_cert_profile_t)j->profile, j->days,
                                 der, &n, &j->pop_valid, &j->e);
            /* A request that fails its proof of possession is a verdict, not
             * an error, and nothing is written for it. */
            if (!j->rc && j->pop_valid)
                j->rc = write_out(j->out_path, der, n, j->pem, "CERTIFICATE", &j->e);
            /* Shown with the result: the serial is random, 160 bits, and it
             * is the number a revocation will ask for. */
            if (!j->rc && j->pop_valid) j->serial_hex = cert_serial_hex(der, n);
            j->out_len = n;
            g_free(der);
        }
        g_free(ca);
        g_free(csr);
        break;
    }
    case J_DB_LOAD:
        j->rc = db_load_e(j->db_path, &j->db, &j->e);
        j->have_db = !j->rc;
        break;
    case J_REVOKE: run_revoke(j); break;
    case J_CRL:    run_crl(j);    break;
    case J_OCSP:   run_ocsp(j);   break;
    case J_TOKEN_INIT: run_token_init(j); break;
    case J_SIGN:       run_sign(j);       break;
    case J_VERIFY:     run_verify(j);     break;
    case J_CMS_SIGN:   run_cms_sign(j);   break;
    case J_CMS_VERIFY: run_cms_verify(j); break;
    case J_X_MODULE:   run_x_module(j);   break;
    case J_X_MECHS:    run_x_mechs(j);    break;
    case J_X_REFRESH:  x_refresh(j);      break;
    case J_X_OPEN: {
        pkiops_handle s = 0;
        j->rc = pkiops_session_open(j->slot, j->rw, &s, &j->e);
        if (!j->rc) { j->xs[j->n_xs++] = s; j->target = s; }
        x_refresh(j);
        break;
    }
    case J_X_LOGIN:
        j->rc = pkiops_login(j->target, j->user_type, j->pin, j->pin_len, &j->e);
        if (j->pin) OPENSSL_cleanse(j->pin, j->pin_len);
        x_refresh(j);
        break;
    case J_X_LOGOUT:
        j->rc = pkiops_logout(j->target, &j->e);
        x_refresh(j);
        break;
    case J_X_CLOSE:
        j->rc = pkiops_session_close_e(j->target, &j->e);
        x_refresh(j);
        break;
    case J_X_CLOSE_ALL:
        j->rc = pkiops_session_close_all(j->slot, &j->e);
        x_refresh(j);
        break;
    case J_X_SET_PIN:
        j->rc = pkiops_set_pin(j->target, j->pin, j->pin_len, j->new_pin, j->new_pin_len, &j->e);
        if (j->pin) OPENSSL_cleanse(j->pin, j->pin_len);
        OPENSSL_cleanse(j->new_pin, j->new_pin_len);
        x_refresh(j);
        break;
    case J_X_INIT_PIN:
        j->rc = pkiops_init_pin(j->target, j->new_pin, j->new_pin_len, &j->e);
        OPENSSL_cleanse(j->new_pin, j->new_pin_len);
        x_refresh(j);
        break;
    case J_X_FIND:
        j->rc = x_find(j, &j->e);
        break;
    case J_X_ATTRS:
        j->rc = x_attrs(j, j->object, &j->e);
        break;
    case J_X_SIZE:
        j->rc = pkiops_object_size(j->target, j->object, &j->size, &j->e);
        break;
    case J_X_SET_ATTR:
        j->rc = pkiops_attr_set(j->target, j->object, &j->tmpl, &j->e);
        x_after(j, j->object);
        break;
    case J_X_COPY:
        j->rc = pkiops_copy(j->target, j->object, &j->tmpl, &j->new_object, &j->e);
        x_after(j, j->rc ? j->object : j->new_object);
        break;
    case J_X_CREATE:
        j->rc = pkiops_create(j->target, &j->tmpl, &j->new_object, &j->e);
        x_after(j, j->rc ? 0 : j->new_object);
        break;
    case J_X_DESTROY:
        j->rc = pkiops_destroy(j->target, j->object, &j->e);
        x_after(j, j->rc ? j->object : 0);
        break;
    case J_X_OP:
        x_run_op(j);
        break;
    case J_X_IMPORT:
        x_run_import(j);
        break;
    case J_X_EXPORT:
        x_run_export(j);
        break;
    }
}

static void set_x_slots(const struct pkiops_slot *sl, size_t n);

/* The Token tab's slot list, and the expert drop-downs with it: a token
 * initialised in the Token tab is in both, not only in the one it was made
 * in. */
static void show_slots(struct job *j) {
    set_x_slots(j->slots, j->n_slots);
    free(A.slots);
    A.slots = j->slots; A.n_slots = j->n_slots;
    j->slots = NULL;
    A.selected = -1;
    clear_list(A.slots_box);
    for (size_t i = 0; i < A.n_slots; i++) {
        char t[96];
        if (A.slots[i].has_token)
            snprintf(t, sizeof t, "slot %lu   \"%s\"", A.slots[i].id, A.slots[i].label);
        else
            snprintf(t, sizeof t, "slot %lu   (no token)", A.slots[i].id);
        list_add(A.slots_box, t);
    }
}

/* --- operator mode: the published CRL ------------------------------------ */

enum crl_state { CRL_NONE, CRL_UNREADABLE, CRL_FRESH, CRL_DUE, CRL_EXPIRED };

/* What the CRL published at `path` says about itself, and a sentence saying
 * it. Due means less than a third of its validity is left: time to publish
 * the next one, while the current one still holds. Read on the main thread:
 * a CRL is small, and this runs once a minute. */
static enum crl_state crl_state_of(const char *path, char *text, size_t cap) {
    if (!path) { snprintf(text, cap, "No CRL location chosen."); return CRL_NONE; }
    gchar *buf = NULL; gsize len = 0;
    if (!g_file_get_contents(path, &buf, &len, NULL)) {
        snprintf(text, cap, "No CRL published at %s yet.", path);
        return CRL_NONE;
    }
    X509_CRL *crl = NULL;
    if (len > 11 && memcmp(buf, "-----BEGIN ", 11) == 0) {
        BIO *b = BIO_new_mem_buf(buf, (int)len);
        if (b) crl = PEM_read_bio_X509_CRL(b, NULL, NULL, NULL);
        BIO_free(b);
    } else {
        const unsigned char *p = (const unsigned char *)buf;
        crl = d2i_X509_CRL(NULL, &p, (long)len);
    }
    g_free(buf);
    const ASN1_TIME *this_up = crl ? X509_CRL_get0_lastUpdate(crl) : NULL;
    const ASN1_TIME *next_up = crl ? X509_CRL_get0_nextUpdate(crl) : NULL;
    int dd = 0, ds = 0, td = 0, ts = 0;
    struct tm next_tm;
    memset(&next_tm, 0, sizeof next_tm);
    if (!crl || !this_up || !next_up
        || !ASN1_TIME_diff(&dd, &ds, NULL, next_up)
        || !ASN1_TIME_diff(&td, &ts, this_up, next_up)
        || !ASN1_TIME_to_tm(next_up, &next_tm)) {
        X509_CRL_free(crl);
        snprintf(text, cap, "%s is not a CRL this interface can read, or has no "
                 "nextUpdate.", path);
        return CRL_UNREADABLE;
    }
    X509_CRL_free(crl);
    char when[32];
    strftime(when, sizeof when, "%Y-%m-%d %H:%M UTC", &next_tm);
    long long left = (long long)dd * 86400 + ds, total = (long long)td * 86400 + ts;
    if (left <= 0) {
        snprintf(text, cap, "The CRL at %s EXPIRED on %s. Verifiers now treat every "
                 "certificate pointing at it as unverifiable. Publish a new one.",
                 path, when);
        return CRL_EXPIRED;
    }
    char in[32];
    if (left >= 86400) snprintf(in, sizeof in, "%lld days", left / 86400);
    else               snprintf(in, sizeof in, "%lld hours", left / 3600);
    if (left * 3 < total) {
        snprintf(text, cap, "The CRL at %s expires on %s, in %s: less than a third of "
                 "its validity is left. Publish the next one now.", path, when, in);
        return CRL_DUE;
    }
    snprintf(text, cap, "The CRL at %s is valid until %s (%s).", path, when, in);
    return CRL_FRESH;
}

static void set_state_class(GtkWidget *w, enum crl_state s) {
    gtk_widget_remove_css_class(w, "error");
    gtk_widget_remove_css_class(w, "warning");
    gtk_widget_remove_css_class(w, "success");
    gtk_widget_add_css_class(w, s == CRL_FRESH ? "success"
                              : s == CRL_DUE   ? "warning" : "error");
}

static void refresh_crl_status(void) {
    if (A.closing || !A.op_crl_status) return;
    char text[1200];
    enum crl_state s = crl_state_of(A.op_crl_path, text, sizeof text);
    gtk_label_set_text(GTK_LABEL(A.op_crl_status), text);
    gtk_label_set_text(GTK_LABEL(A.op_issue_banner), text);
    set_state_class(A.op_crl_status, s);
    set_state_class(A.op_issue_banner, s);
}

static gboolean on_crl_tick(gpointer ud) {
    (void)ud;
    if (A.closing) return G_SOURCE_REMOVE;
    refresh_crl_status();
    return G_SOURCE_CONTINUE;
}

/* A file button's label is the file's name; the tooltip, its path. */
static void set_file_label(GtkWidget *btn, const char *path) {
    char *base = g_path_get_basename(path);
    gtk_button_set_label(GTK_BUTTON(btn), base);
    g_free(base);
    gtk_widget_set_tooltip_text(btn, path);
}

static void select_key(GtkWidget *drop, const char *label) {
    guint n = g_list_model_get_n_items(G_LIST_MODEL(A.key_labels));
    for (guint i = 0; i < n; i++)
        if (!strcmp(gtk_string_list_get_string(A.key_labels, i), label)) {
            gtk_drop_down_set_selected(GTK_DROP_DOWN(drop), i);
            return;
        }
}

/* The database as a job left it: every entry, and the number the next CRL
 * will carry. */
static void show_db(struct job *j) {
    clear_list(A.db_list);
    for (size_t i = 0; i < j->db.n; i++) {
        const fhsm_rev_entry_t *en = &j->db.e[i];
        char hex[sizeof en->serial * 2 + 1];
        for (size_t k = 0; k < en->serial_len && k < sizeof en->serial; k++)
            snprintf(hex + 2 * k, 3, "%02X", en->serial[k]);
        hex[2 * (en->serial_len < sizeof en->serial ? en->serial_len : sizeof en->serial)] = '\0';
        const char *why = en->reason >= 0 ? fhsm_rev_reason_name(en->reason) : NULL;
        char t[256];
        snprintf(t, sizeof t, "%s   %s   %s", hex, en->date, why ? why : "-");
        list_add(A.db_list, t);
    }
    if (j->db.n == 0) list_add(A.db_list, "(nothing revoked)");
    char info[160];
    snprintf(info, sizeof info, "%zu revoked; the next CRL will be number %llu.",
             j->db.n, j->db.crl_number + 1);
    gtk_label_set_text(GTK_LABEL(A.db_info), info);
}

static void clear_key_labels(void) {
    gtk_string_list_splice(A.key_labels, 0,
                           g_list_model_get_n_items(G_LIST_MODEL(A.key_labels)), NULL);
}

/* The object list and what it shows, emptied together. */
static void clear_objects(void) {
    gtk_string_list_splice(A.enc_labels, 0,
                           g_list_model_get_n_items(G_LIST_MODEL(A.enc_labels)), NULL);
    clear_list(A.keys_box);
    gtk_label_set_text(GTK_LABEL(A.attr_view), "");
    free(A.objs);
    A.objs = NULL;
    A.n_objs = 0;
}

static void show_keys(struct job *j) {
    /* The Certificates tab signs with a private key, named by its label. */
    clear_key_labels();
    for (size_t i = 0; i < j->n_keys; i++)
        if (j->keys[i].is_private && j->keys[i].label[0])
            gtk_string_list_append(A.key_labels, j->keys[i].label);
    /* Every object, certificates first, each with the algorithm the signing
     * tabs know it by when it has one. The rows are the objects, in order, so
     * a selected row's index is the object to delete. */
    clear_objects();
    A.objs = j->objs; A.n_objs = j->n_objs;
    j->objs = NULL; j->n_objs = 0;
    /* What the Encryption tab can encrypt for: an AES key, or the public half
     * of an rsa-oaep pair -- one entry per label. */
    for (size_t i = 0; i < A.n_objs; i++) {
        const struct pkiops_object *o = &A.objs[i];
        int aes = o->cls == PKIOPS_OBJ_SECRET && !strncmp(o->alg, "aes", 3);
        int oaep = o->cls == PKIOPS_OBJ_PUBLIC && !strcmp(o->alg, "rsa-oaep");
        if ((aes || oaep) && o->label[0]) gtk_string_list_append(A.enc_labels, o->label);
    }
    for (size_t i = 0; i < A.n_objs; i++) {
        const struct pkiops_object *o = &A.objs[i];
        /* A secret key or an rsa-oaep key carries its own name; a signing
         * key's comes from pkiops_keys. */
        const char *alg = o->alg;
        for (size_t k = 0; !alg[0] && k < j->n_keys; k++)
            if (j->keys[k].handle == o->handle) alg = j->keys[k].alg;
        char t[200];
        snprintf(t, sizeof t, "%-11s  object %lu   \"%s\"   %s",
                 pkiops_obj_class_name(o->cls), o->handle, o->label, alg);
        list_add(A.keys_box, t);
    }
    /* Logged in, so the list is everything the token holds for this user:
     * an empty one is what operator mode needs to see before it will
     * re-initialise the token. */
    A.empty_slot = (A.n_objs == 0 && A.selected >= 0 && (size_t)A.selected < A.n_slots)
                 ? (long)A.slots[A.selected].id : -1;
    if (A.n_objs == 0) {
        list_add(A.keys_box, "(nothing on this token)");
        GtkListBoxRow *r = gtk_list_box_get_row_at_index(GTK_LIST_BOX(A.keys_box), 0);
        if (r) gtk_list_box_row_set_selectable(r, FALSE);
    }
}

/* --- expert mode, on the main thread ------------------------------------ */

/* The slots both expert drop-downs offer, and their identifiers row for row. */
static void set_x_slots(const struct pkiops_slot *sl, size_t n) {
    g_free(A.x_slot_ids);
    A.x_slot_ids = n ? g_new(pkiops_handle, n) : NULL;
    A.n_x_slots = n;
    char **names = g_new0(char *, n + 1);
    for (size_t i = 0; i < n; i++) {
        A.x_slot_ids[i] = sl[i].id;
        names[i] = sl[i].has_token
            ? g_strdup_printf("slot %lu  \"%s\"", (unsigned long)sl[i].id, sl[i].label)
            : g_strdup_printf("slot %lu  (no token)", (unsigned long)sl[i].id);
    }
    guint old = g_list_model_get_n_items(G_LIST_MODEL(A.x_slot_names));
    gtk_string_list_splice(A.x_slot_names, 0, old, (const char *const *)names);
    g_strfreev(names);
}

/* The slot a drop-down shows, or -1. */
static int x_slot_of(GtkWidget *drop, pkiops_handle *out) {
    guint i = gtk_drop_down_get_selected(GTK_DROP_DOWN(drop));
    if (i == GTK_INVALID_LIST_POSITION || (size_t)i >= A.n_x_slots) return -1;
    *out = A.x_slot_ids[i];
    return 0;
}

static void x_session_label(void);
static void x_select_row(GtkWidget *list, int idx);

/* The list again, keeping the selected session selected -- or selecting the
 * one just opened. */
static void show_x_sessions(struct job *j) {
    if (!j->x_rows) return;
    pkiops_handle keep = 0;
    GtkListBoxRow *r = gtk_list_box_get_selected_row(GTK_LIST_BOX(A.x_sess_list));
    int was = r ? gtk_list_box_row_get_index(r) : -1;
    if (was >= 0 && (size_t)was < A.n_x_sess) keep = A.x_sess[was];
    if (j->kind == J_X_OPEN && !j->rc) keep = j->target;
    A.x_quiet = 1;
    clear_list(A.x_sess_list);
    A.n_x_sess = 0;
    int at = -1;
    for (size_t i = 0; i < j->n_xs; i++) {
        if (!j->x_alive[i]) continue;
        if (A.n_x_sess >= G_N_ELEMENTS(A.x_sess)) break;
        if (keep && j->xs[i] == keep) at = (int)A.n_x_sess;
        A.x_sess[A.n_x_sess++] = j->xs[i];
        list_add(A.x_sess_list, j->x_rows[i]);
    }
    A.x_quiet = 0;
    x_select_row(A.x_sess_list, at);
    x_session_label();
}

static void clear_x_objects(void);
static void x_op_clear_out(void);

static void clear_x(void) {
    x_op_clear_out();
    if (A.x_op_result) gtk_label_set_text(GTK_LABEL(A.x_op_result), "");
    if (A.x_io_result) gtk_label_set_text(GTK_LABEL(A.x_io_result), "");
    A.n_x_sess = 0;
    A.x_quiet = 1;
    clear_list(A.x_sess_list);
    A.x_quiet = 0;
    clear_x_objects();
    x_session_label();
    set_x_slots(NULL, 0);
    gtk_label_set_text(GTK_LABEL(A.x_module_view), "");
    gtk_label_set_text(GTK_LABEL(A.x_mech_view), "");
}

static const char *x_what(enum job_kind k) {
    switch (k) {
    case J_X_OPEN:      return "C_OpenSession";
    case J_X_LOGIN:     return "C_Login";
    case J_X_LOGOUT:    return "C_Logout";
    case J_X_CLOSE:     return "C_CloseSession";
    case J_X_CLOSE_ALL: return "C_CloseAllSessions";
    case J_X_SET_PIN:   return "C_SetPIN";
    case J_X_INIT_PIN:  return "C_InitPIN";
    default:            return "Reading the sessions";
    }
}

/* What a session call did, once it has answered. */
static void x_session_done(struct job *j) {
    show_x_sessions(j);
    if (j->rc) { status_err(x_what(j->kind), &j->e); return; }
    char msg[400];
    switch (j->kind) {
    case J_X_OPEN:
        snprintf(msg, sizeof msg, "Session %lu opened on slot %lu, %s.",
                 (unsigned long)j->target, (unsigned long)j->slot,
                 j->rw ? "read-write" : "read-only");
        break;
    case J_X_LOGIN:
        snprintf(msg, sizeof msg, "Logged in as %s on session %lu. The login is the "
                 "token's: every session on it, the Token tab's included, shares it.",
                 p11_cku_name(j->user_type) ? p11_cku_name(j->user_type) : "?",
                 (unsigned long)j->target);
        break;
    case J_X_LOGOUT:
        snprintf(msg, sizeof msg, "Logged out on session %lu, and so for every session "
                 "on the token.", (unsigned long)j->target);
        break;
    case J_X_CLOSE:
        snprintf(msg, sizeof msg, "Session %lu closed.", (unsigned long)j->target);
        break;
    case J_X_CLOSE_ALL:
        snprintf(msg, sizeof msg, "Every session on slot %lu closed.", (unsigned long)j->slot);
        /* The Token tab's session was one of them if it was on that slot. */
        if (A.logged_in && A.selected >= 0 && (size_t)A.selected < A.n_slots
            && A.slots[A.selected].id == j->slot) {
            A.logged_in = 0;
            A.session = 0;
            clear_objects();
            clear_key_labels();
            snprintf(msg, sizeof msg, "Every session on slot %lu closed, the Token tab's "
                     "included: log in there again to use it.", (unsigned long)j->slot);
        }
        break;
    case J_X_SET_PIN:
        snprintf(msg, sizeof msg, "C_SetPIN: the PIN was changed, on session %lu.",
                 (unsigned long)j->target);
        break;
    case J_X_INIT_PIN:
        snprintf(msg, sizeof msg, "C_InitPIN: the user PIN was set, on session %lu.",
                 (unsigned long)j->target);
        break;
    default:
        snprintf(msg, sizeof msg, "%zu session(s).", A.n_x_sess);
        break;
    }
    status(msg);
}

/* --- expert mode, stage 2: objects, on the main thread ------------------ */

static void x_select_row(GtkWidget *list, int idx) {
    GtkListBoxRow *r = idx >= 0 ? gtk_list_box_get_row_at_index(GTK_LIST_BOX(list), idx) : NULL;
    A.x_quiet = 1;
    if (r) gtk_list_box_select_row(GTK_LIST_BOX(list), r);
    else   gtk_list_box_unselect_all(GTK_LIST_BOX(list));
    A.x_quiet = 0;
}

static void clear_x_objects(void) {
    g_free(A.x_objs);
    A.x_objs = NULL; A.n_x_objs = 0;
    A.x_quiet = 1;
    clear_list(A.x_obj_list);
    A.x_quiet = 0;
    gtk_label_set_text(GTK_LABEL(A.x_obj_attrs), "");
}

static void x_show_attrs(const char *text) {
    gtk_label_set_text(GTK_LABEL(A.x_obj_attrs), text ? text : "");
}

static const char *x_obj_what(enum job_kind k) {
    switch (k) {
    case J_X_FIND:     return "C_FindObjects";
    case J_X_ATTRS:    return "C_GetAttributeValue";
    case J_X_SIZE:     return "C_GetObjectSize";
    case J_X_SET_ATTR: return "C_SetAttributeValue";
    case J_X_COPY:     return "C_CopyObject";
    case J_X_CREATE:   return "C_CreateObject";
    case J_X_DESTROY:  return "C_DestroyObject";
    default:           return "Objects";
    }
}

static void x_objects_done(struct job *j) {
    if (j->found_rows) {
        clear_x_objects();
        A.x_objs = g_new(pkiops_handle, j->n_found ? j->n_found : 1);
        if (j->n_found) memcpy(A.x_objs, j->found, j->n_found * sizeof *A.x_objs);
        A.n_x_objs = j->n_found;
        A.x_quiet = 1;
        for (size_t i = 0; i < j->n_found; i++) list_add(A.x_obj_list, j->found_rows[i]);
        A.x_quiet = 0;
        int at = -1;
        for (size_t i = 0; j->shown && i < j->n_found; i++)
            if (j->found[i] == j->shown) at = (int)i;
        x_select_row(A.x_obj_list, at);
    }
    if (j->attr_text) x_show_attrs(j->attr_text);
    else if (j->kind == J_X_DESTROY && !j->rc) x_show_attrs("");
    if (j->rc) { status_err(x_obj_what(j->kind), &j->e); return; }
    char msg[300];
    switch (j->kind) {
    case J_X_FIND:
        snprintf(msg, sizeof msg, "%zu object(s) found%s.", j->n_found,
                 j->n_found >= 1000 ? " -- the search stops at 1000" : "");
        break;
    case J_X_SET_ATTR:
        snprintf(msg, sizeof msg, "C_SetAttributeValue: object %lu changed, as read back below.",
                 (unsigned long)j->object);
        break;
    case J_X_COPY:
        snprintf(msg, sizeof msg, "C_CopyObject: object %lu copied as object %lu.",
                 (unsigned long)j->object, (unsigned long)j->new_object);
        break;
    case J_X_CREATE:
        snprintf(msg, sizeof msg, "C_CreateObject: object %lu created. It is in the list "
                 "if the search's template matches it.", (unsigned long)j->new_object);
        break;
    case J_X_DESTROY:
        snprintf(msg, sizeof msg, "C_DestroyObject: object %lu destroyed.", (unsigned long)j->object);
        break;
    default:
        msg[0] = '\0';
        break;
    }
    status(msg);
}

/* --- expert mode, stage 3: operations, on the main thread --------------- */

#define X_OP_SHOWN 4096             /* bytes shown in hex; Save output writes all */

static void x_op_clear_out(void) {
    if (A.x_op_out) { OPENSSL_cleanse(A.x_op_out, A.x_op_out_len); free(A.x_op_out); }
    A.x_op_out = NULL;
    A.x_op_out_len = 0;
}

static void x_op_done(struct job *j) {
    const struct x_opdef *d = &XOPS[j->x_op];
    GString *g = g_string_new(NULL);
    char line[600];
    if (j->x_op != XO_RANDOM)
        g_string_append_printf(g, "%s: %s\n", d->call, p11_mech_describe(&j->mech, line, sizeof line));
    else
        g_string_append_printf(g, "%s: %zu bytes asked for\n", d->call, j->rand_len);
    x_op_clear_out();
    if (j->rc) {
        g_string_append_printf(g, "\n%s", j->e.msg);
        status_err(d->call, &j->e);
    } else {
        switch (j->x_op) {
        case XO_VERIFY:
            g_string_append(g, "\nValid: the module answered CKR_OK.\n");
            break;
        case XO_UNWRAP: case XO_DERIVE: case XO_GENKEY:
            g_string_append_printf(g, "\nNew key: object %lu. The Objects tab shows it after a "
                                   "search.\n", (unsigned long)j->new_object);
            break;
        case XO_GENPAIR:
            g_string_append_printf(g, "\nPublic key: object %lu. Private key: object %lu.\n",
                                   (unsigned long)j->new_object, (unsigned long)j->new2);
            break;
        default: {
            g_string_append_printf(g, "\n%zu bytes out%s\n", j->xout_len,
                                   j->xout_len > X_OP_SHOWN ? " -- the first 4096 shown; "
                                   "Save output writes all of them" : "");
            size_t shown = j->xout_len < X_OP_SHOWN ? j->xout_len : X_OP_SHOWN;
            for (size_t i = 0; i < shown; i++)
                g_string_append_printf(g, "%02x%s", j->xout[i],
                                       (i + 1) % 32 == 0 || i + 1 == shown ? "\n" : "");
            /* Kept for Save output; the job's copy goes with the job. */
            A.x_op_out = j->xout;
            A.x_op_out_len = j->xout_len;
            j->xout = NULL;
            j->xout_len = 0;
            break;
        }
        }
        snprintf(line, sizeof line, "%s: done.", d->call);
        status(line);
    }
    gtk_label_set_text(GTK_LABEL(A.x_op_result), g->str);
    OPENSSL_cleanse(g->str, g->len);
    g_string_free(g, TRUE);
}

/* --- expert mode, stage 4: import and export, on the main thread -------- */

static void x_io_done(struct job *j) {
    GString *g = g_string_new(NULL);
    if (j->rc) {
        g_string_append(g, j->e.msg);
        status_err(j->kind == J_X_IMPORT ? "Import" : "Export", &j->e);
    } else if (j->kind == J_X_EXPORT) {
        g_string_append_printf(g, "Object %lu: %s, %zu bytes of DER, written to %s%s.\n",
                               (unsigned long)j->object,
                               !strcmp(j->pem_label, "CERTIFICATE") ? "a certificate" : "a public key",
                               j->xout_len, j->out_path, j->pem ? " as PEM" : "");
        status("Exported.");
    } else {
        const struct pkiops_import_result *r = &j->xres;
        if (r->what[0]) g_string_append_printf(g, "The key: %s.\n", r->what);
        if (r->priv) g_string_append_printf(g, "Private key: object %lu.\n", (unsigned long)r->priv);
        if (r->pub)  g_string_append_printf(g, "Public key: object %lu.\n", (unsigned long)r->pub);
        if (r->cert) g_string_append_printf(g, "Certificate: object %lu.\n", (unsigned long)r->cert);
        if (r->id_len) {
            g_string_append(g, "CKA_ID: ");
            for (size_t i = 0; i < r->id_len; i++) g_string_append_printf(g, "%02x", r->id[i]);
            g_string_append(g, j->xid_len ? " (typed)\n" : " (the SHA-1 of the public key)\n");
        }
        if (r->others)
            g_string_append_printf(g, "The file holds %zu more certificate%s, of the chain: not "
                                   "imported. Import each one as a certificate.\n",
                                   r->others, r->others == 1 ? "" : "s");
        g_string_append(g, "The Objects tab shows them after a search.\n");
        status("Imported.");
    }
    gtk_label_set_text(GTK_LABEL(A.x_io_result), g->str);
    g_string_free(g, TRUE);
}

static void job_done(GObject *src, GAsyncResult *res, gpointer ud) {
    (void)src; (void)ud;
    struct job *j = g_task_get_task_data(G_TASK(res));
    A.busy = 0;
    switch (j->kind) {
    case J_LOAD:
        if (j->rc) {
            status_err("Loading the module", &j->e);
            /* The module says which of its three integrity failures this is
             * on stderr, and they call for different things; the window only
             * has the code, so it points there instead of guessing. */
            if (strstr(j->e.msg, "0x80000002"))
                status("Loading the module: its integrity self-test refused to start "
                       "(0x80000002). The terminal that launched this window says why: "
                       "an unsigned build of your own wants `make integrity`; a digest "
                       "that does not match means the file changed after signing.");
            break;
        }
        A.loaded = 1;
        show_slots(j);
        status("Module loaded. Choose a slot holding a token, then log in.");
        break;
    case J_UNLOAD:
        A.loaded = 0;
        A.logged_in = 0;
        A.session = 0;
        free(A.slots);
        A.slots = NULL; A.n_slots = 0;
        A.selected = -1;
        clear_list(A.slots_box);
        clear_objects();
        clear_key_labels();
        clear_x();
        A.empty_slot = -1;
        status("Module unloaded. Load the same one or another.");
        break;
    case J_SLOTS:
        if (!j->rc) show_slots(j);
        break;
    case J_LOGIN:
        if (j->rc && !j->session) { status_err("Logging in", &j->e); break; }
        A.logged_in = 1;
        A.session = j->session;
        if (j->rc) status_err("Listing the keys", &j->e);
        else { show_keys(j); status("Logged in."); }
        break;
    case J_KEYS:
        if (j->rc) status_err("Listing the keys", &j->e);
        else show_keys(j);
        break;
    case J_KEYGEN:
        if (j->rc) {
            status_err(j->skey >= 0 ? "Generating the key" : "Generating the key pair", &j->e);
            if (strstr(j->e.msg, "0x70")) {
                char msg[400];
                snprintf(msg, sizeof msg, "Generating the key: this module does not "
                         "offer %s (CKR_MECHANISM_INVALID).%s",
                         j->skey >= 0 ? pkiops_skey_name((enum pkiops_skey)j->skey)
                                      : pkiops_alg_name((enum pkiops_alg)j->alg),
                         j->skey < 0 && j->alg == PKIOPS_ALG_COMPOSITE
                             ? " The composite exists only in builds made with "
                               "PROFILE=all-mechanisms." : "");
                status(msg);
            }
        } else {
            show_keys(j);
            status(j->skey == PKIOPS_SKEY_RSA_OAEP ? "Encryption key pair generated."
                   : j->skey >= 0 ? "Secret key generated." : "Key pair generated.");
        }
        break;
    case J_DELETE: {
        char msg[4400];
        if (j->rc) {
            char head[96];
            snprintf(head, sizeof head, "Deleting (%zu of %zu deleted before the refusal)",
                     j->n_deleted, j->n_del);
            snprintf(msg, sizeof msg, "%s: %s", head, j->e.msg);
            size_t n = strlen(msg);
            if (n && msg[n-1] == '\n') msg[n-1] = '\0';
            status(msg);
        }
        if (j->keys || j->objs) show_keys(j);
        if (!j->rc) {
            snprintf(msg, sizeof msg, "Deleted %zu object%s from the token.%s",
                     j->n_deleted, j->n_deleted == 1 ? "" : "s",
                     A.n_objs == 0 ? " The token is now empty: log out to re-initialise it."
                                   : "");
            status(msg);
        }
        break;
    }
    case J_ENCRYPT:
    case J_ENC_CERT:
    case J_DECRYPT: {
        const char *what = j->kind == J_DECRYPT ? "Decrypting" : "Encrypting";
        if (j->rc) { status_err(what, &j->e); break; }
        char *base = g_path_get_basename(j->out_path);
        char msg[400];
        if (j->kind == J_DECRYPT)
            snprintf(msg, sizeof msg, "Decrypted with \"%s\" into %s.", j->used, base);
        else if (j->kind == J_ENCRYPT)
            snprintf(msg, sizeof msg, "Encrypted for \"%s\" into %s.", j->label, base);
        else
            snprintf(msg, sizeof msg, "Encrypted for the certificate's holder into %s.", base);
        g_free(base);
        status(msg);
        break;
    }
    case J_ATTRS: {
        /* Shown only if that object is still the one selected: a click on
         * another row while this ran has its own job coming. */
        GtkListBoxRow *r = gtk_list_box_get_selected_row(GTK_LIST_BOX(A.keys_box));
        int idx = r ? gtk_list_box_row_get_index(r) : -1;
        if (idx < 0 || (size_t)idx >= A.n_objs || A.objs[idx].handle != j->object) break;
        if (j->rc) { gtk_label_set_text(GTK_LABEL(A.attr_view), j->e.msg); break; }
        GString *t = g_string_new(NULL);
        for (size_t i = 0; i < j->n_attrs; i++)
            g_string_append_printf(t, "%s%-24s %s", i ? "\n" : "",
                                   j->attrs[i].name, j->attrs[i].value);
        gtk_label_set_text(GTK_LABEL(A.attr_view), t->str);
        g_string_free(t, TRUE);
        break;
    }
    case J_LOGOUT:
        A.logged_in = 0;
        A.session = 0;
        clear_objects();
        clear_key_labels();
        if (!j->rc) show_slots(j);
        status("Logged out: the session is closed.");
        break;
    case J_CSR:
    case J_ROOT:
    case J_ISSUE: {
        const char *what = j->kind == J_CSR  ? "Making the request"
                         : j->kind == J_ROOT ? "Making the root"
                         :                     "Issuing";
        if (j->rc) { status_err(what, &j->e); break; }
        if (j->kind == J_ISSUE && !j->pop_valid) {
            status("Issuing: the request's signature does not match the key it carries. "
                   "Nothing was issued. Either the request was altered after signing, or "
                   "whoever produced it does not hold the private key it asks to have "
                   "certified.");
            break;
        }
        char msg[1200];
        int w = snprintf(msg, sizeof msg, "%s written to %s (%zu bytes of DER, saved as %s).%s%s",
                         j->kind == J_CSR ? "Request" : "Certificate",
                         j->out_path, j->out_len, j->pem ? "PEM" : "DER",
                         j->serial_hex ? " Serial: " : "",
                         j->serial_hex ? j->serial_hex : "");
        /* fhsm-ca's note, word for word in substance: a delegated responder
         * carries ocsp-nocheck, so its validity is the only control left. */
        if (w > 0 && (size_t)w < sizeof msg
            && j->kind == J_ISSUE && j->profile == FHSM_CERT_OCSP_RESPONDER && j->days > 90)
            snprintf(msg + w, sizeof msg - (size_t)w,
                     " NOTE: %d days for a delegated responder. It carries "
                     "id-pkix-ocsp-nocheck, so revoking it is not something a verifier "
                     "will observe; short validity is the only control that remains.",
                     j->days);
        status(msg);
        break;
    }
    case J_DB_LOAD:
        if (j->rc) {
            /* Not kept as the database: what cannot be read cannot be added to. */
            g_free(A.db_path);
            A.db_path = NULL;
            gtk_button_set_label(GTK_BUTTON(A.db_btn), "Open\xe2\x80\xa6");
            gtk_widget_set_tooltip_text(A.db_btn, NULL);
            clear_list(A.db_list);
            status_err("Reading the database", &j->e);
            break;
        }
        show_db(j);
        status(NULL);
        break;
    case J_REVOKE: {
        if (j->rc) { status_err("Recording the revocation", &j->e); break; }
        show_db(j);
        char msg[600];
        if (j->already)
            snprintf(msg, sizeof msg,
                     "Serial %s is already revoked, on %s. The database was left "
                     "unchanged. Remove the line by hand if the date or reason must "
                     "be corrected.", j->serial_hex, j->already_date);
        else
            snprintf(msg, sizeof msg,
                     "Recorded. %zu revoked in total. Nothing is signed yet: publish "
                     "a CRL to say so.", j->db.n);
        status(msg);
        break;
    }
    case J_CRL: {
        if (j->rc) { status_err("Signing the CRL", &j->e); break; }
        show_db(j);
        char msg[1200];
        snprintf(msg, sizeof msg, "CRL number %llu, %zu revoked, valid %d days, "
                 "written to %s.", j->db.crl_number, j->db.n, j->days, j->out_path);
        status(msg);
        break;
    }
    case J_OCSP: {
        if (j->rc) { status_err("Answering the OCSP request", &j->e); break; }
        char msg[1200];
        snprintf(msg, sizeof msg, "%zu asked, %zu ours (%zu revoked), %zu unknown, "
                 "valid %d days, %s. Response written to %s.",
                 j->stats.asked, j->stats.ours, j->stats.revoked, j->stats.unknown,
                 j->days, j->stats.nonce_echoed ? "nonce echoed" : "no nonce",
                 j->out_path);
        status(msg);
        break;
    }
    case J_SIGN:
    case J_CMS_SIGN: {
        if (j->rc) { status_err("Signing", &j->e); break; }
        char msg[1200];
        snprintf(msg, sizeof msg, "%zu-byte detached %s written to %s.", j->out_len,
                 j->kind == J_SIGN ? "signature" : "CMS SignedData", j->out_path);
        status(msg);
        break;
    }
    case J_VERIFY: {
        if (j->rc) { status_err("Verifying", &j->e); break; }
        char msg[400];
        /* A signature that does not match is a verdict, not a failure to run,
         * and the two are worded apart, as fhsm-sign's exit codes are. */
        snprintf(msg, sizeof msg, j->verdict
                 ? "VERIFIED: the signature matches this data under key \"%s\"."
                 : "NOT VERIFIED: the signature does not match this data under key \"%s\".",
                 j->label);
        status(msg);
        break;
    }
    case J_CMS_VERIFY:
        if (j->rc) { status_err("Checking the CMS", &j->e); break; }
        status(j->verdict > 0 ? "VERIFIED: the CMS matches this data."
             : j->verdict == 0 ? "NOT VERIFIED: the CMS does not match this data."
             : "This is not a composite CMS this interface can read. That is a "
               "different problem from a signature that does not match.");
        break;
    case J_TOKEN_INIT: {
        if (j->rc) { status_err("Initialising the token", &j->e); break; }
        show_slots(j);
        char msg[300];
        snprintf(msg, sizeof msg, "Slot %lu initialised as \"%s\", user PIN set. Next: "
                 "choose it, log in, and generate a key pair.", j->slot, j->label);
        status(msg);
        break;
    }
    case J_NEW_CA: {
        if (j->n_keys) show_keys(j);
        if (j->rc) { status_err("Creating the CA", &j->e); break; }
        /* The new CA becomes the context: its key and its certificate. */
        g_free(A.op_ca_path);
        A.op_ca_path = g_strdup(j->out_path);
        set_file_label(A.op_ca_btn, A.op_ca_path);
        select_key(A.op_key_drop, j->label);
        char msg[1200];
        snprintf(msg, sizeof msg, "CA \"%s\" created: key pair on the token, root "
                 "certificate in %s. Next: choose the database and where the CRL is "
                 "published, then publish the first CRL.", j->label, j->out_path);
        status(msg);
        break;
    }
    case J_REVOKE_PUBLISH: {
        if (j->rc) { status_err("Revoking and publishing", &j->e); refresh_crl_status(); break; }
        char msg[1200];
        if (j->already)
            snprintf(msg, sizeof msg, "Serial %s is already revoked, on %s. Nothing "
                     "changed, nothing published.", j->serial_hex, j->already_date);
        else
            snprintf(msg, sizeof msg, "Revoked, and published: CRL number %llu, %zu "
                     "revoked, valid %d days, at %s.", j->db.crl_number, j->db.n,
                     j->days, j->out_path);
        status(msg);
        refresh_crl_status();
        break;
    }
    case J_X_MODULE:
        if (j->rc) status_err("Listing the slots", &j->e);
        else {
            set_x_slots(j->slots, j->n_slots);
            status("The module, its slots and tokens, as the module describes them.");
        }
        gtk_label_set_text(GTK_LABEL(A.x_module_view), j->text ? j->text : "");
        break;
    case J_X_MECHS:
        if (j->rc) { status_err("Listing the mechanisms", &j->e); break; }
        gtk_label_set_text(GTK_LABEL(A.x_mech_view), j->text ? j->text : "");
        status(NULL);
        break;
    case J_X_REFRESH: case J_X_OPEN: case J_X_LOGIN: case J_X_LOGOUT: case J_X_CLOSE:
    case J_X_CLOSE_ALL: case J_X_SET_PIN: case J_X_INIT_PIN:
        x_session_done(j);
        break;
    case J_X_ATTRS:
        if (j->rc) { x_show_attrs(""); status_err("C_GetAttributeValue", &j->e); }
        else x_show_attrs(j->attr_text);
        break;
    case J_X_SIZE: {
        if (j->rc) { status_err("C_GetObjectSize", &j->e); break; }
        char msg[160];
        snprintf(msg, sizeof msg, "C_GetObjectSize: object %lu, %lu bytes.",
                 (unsigned long)j->object, j->size);
        status(msg);
        break;
    }
    case J_X_FIND: case J_X_SET_ATTR: case J_X_COPY: case J_X_CREATE: case J_X_DESTROY:
        x_objects_done(j);
        break;
    case J_X_OP:
        x_op_done(j);
        break;
    case J_X_IMPORT: case J_X_EXPORT:
        x_io_done(j);
        break;
    }
    if (j->kind == J_CRL) refresh_crl_status();
    update_sensitivity();
}

static void start(struct job *j) {
    /* Take the focus off any entry before it turns insensitive: an entry that
     * loses its sensitivity while focused never receives its focus-out, and
     * GTK warns about it on stderr. */
    gtk_window_set_focus(GTK_WINDOW(A.win), NULL);
    A.busy = 1;
    update_sensitivity();
    GTask *t = g_task_new(NULL, NULL, job_done, NULL);
    g_task_set_task_data(t, j, job_free);
    g_task_run_in_thread(t, run_job);
    g_object_unref(t);
}

/* What the status line says while a job runs. */
static const char *running_text(enum job_kind k) {
    switch (k) {
    case J_CSR:        return "Signing the request...";
    case J_ROOT:       return "Signing the root...";
    case J_ISSUE:      return "Checking the request, then issuing...";
    case J_CRL:        return "Signing the CRL...";
    case J_OCSP:       return "Answering the OCSP request...";
    case J_SIGN:       return "Signing: the data is streamed to the module...";
    case J_VERIFY:     return "Verifying: the data is streamed to the module...";
    case J_CMS_SIGN:   return "Hashing the data, then signing...";
    case J_CMS_VERIFY: return "Hashing the data, then checking the CMS...";
    case J_NEW_CA:     return "Creating the CA: key pair, then the root...";
    case J_TOKEN_INIT: return "Initialising the token: both PINs are derived, which takes a moment...";
    case J_DELETE:     return "Deleting from the token...";
    case J_ENCRYPT:
    case J_ENC_CERT:   return "Encrypting: the file is streamed, not held...";
    case J_DECRYPT:    return "Decrypting: nothing is kept unless it authenticates...";
    default:           return "Working...";
    }
}

/* --- actions ------------------------------------------------------------- */

static void on_load(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    const char *path = gtk_editable_get_text(GTK_EDITABLE(A.module_entry));
    if (!path || !*path) { status("Name a PKCS#11 module first."); return; }
    struct job *j = g_new0(struct job, 1);
    j->kind = J_LOAD;
    j->module = g_strdup(path);
    status("Loading...");
    start(j);
}

static void on_unload(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    struct job *j = g_new0(struct job, 1);
    j->kind = J_UNLOAD;
    j->session = A.logged_in ? A.session : 0;
    status("Unloading...");
    start(j);
}

static void on_slot_selected(GtkListBox *box, GtkListBoxRow *row, gpointer ud) {
    (void)box; (void)ud;
    if (A.closing) return;          /* the list empties itself as it is destroyed */
    A.selected = row ? gtk_list_box_row_get_index(row) : -1;
    if (A.selected >= 0 && (size_t)A.selected < A.n_slots && !A.slots[A.selected].has_token)
        status("This slot holds no token. Initialise one below.");
    else
        status(NULL);
    update_sensitivity();
}

static void on_login(GtkWidget *w, gpointer ud) {
    (void)w; (void)ud;
    if (A.busy || A.logged_in || A.selected < 0) return;
    const char *pin = gtk_editable_get_text(GTK_EDITABLE(A.pin_entry));
    size_t n = pin ? strlen(pin) : 0;
    if (n == 0) { status("Type the user PIN."); return; }
    struct job *j = g_new0(struct job, 1);
    j->kind = J_LOGIN;
    j->slot = A.slots[A.selected].id;
    j->pin = g_malloc(n);
    j->pin_len = n;
    memcpy(j->pin, pin, n);
    /* Cleared now, before the module is even asked. */
    gtk_editable_set_text(GTK_EDITABLE(A.pin_entry), "");
    status("Logging in...");
    start(j);
}

static void on_logout(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    struct job *j = g_new0(struct job, 1);
    j->kind = J_LOGOUT;
    j->session = A.session;
    start(j);
}

static void clear_init_pins(void) {
    gtk_editable_set_text(GTK_EDITABLE(A.init_so), "");
    gtk_editable_set_text(GTK_EDITABLE(A.init_so2), "");
    gtk_editable_set_text(GTK_EDITABLE(A.init_user), "");
    gtk_editable_set_text(GTK_EDITABLE(A.init_user2), "");
}

static void on_init_answered(GObject *src, GAsyncResult *res, gpointer data) {
    struct job *j = data;
    int choice = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(src), res, NULL);
    if (choice != 1 || A.closing || A.busy || A.logged_in) { job_free(j); return; }
    status(running_text(J_TOKEN_INIT));
    start(j);
}

/* fhsm-token init. Each PIN is typed twice, as a window cannot be scrolled
 * back to check what was typed; all four fields are cleared as soon as they
 * are read, whatever happens next. Re-initialising a token that holds one
 * destroys every key on it: exploration mode asks, as `--force` does at the
 * command line, and operator mode refuses. */
static void on_init(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.loaded || A.logged_in || A.selected < 0
        || (size_t)A.selected >= A.n_slots) return;
    const struct pkiops_slot *sl = &A.slots[A.selected];
    const char *label = gtk_editable_get_text(GTK_EDITABLE(A.init_label));
    if (!label || !*label) label = "freehsm";       /* fhsm-token's default */
    if (strlen(label) > 32) {
        status("The token label is at most 32 characters (PKCS#11 pads it to exactly that).");
        return;
    }
    /* Operator mode re-initialises a token only once it has seen it empty:
     * listed while logged in, with nothing on it. Anything else could hold a
     * CA's key, and C_InitToken does not ask. */
    int seen_empty = sl->has_token && A.empty_slot == (long)sl->id;
    if (A.operator_mode && sl->has_token && !seen_empty) {
        clear_init_pins();
        status("Refused in operator mode: this token may hold keys, and re-initialising "
               "destroys every one. Log in, delete what is on it until the list is empty, "
               "log out, then re-initialise. Exploration mode asks instead of refusing.");
        return;
    }
    const char *so = gtk_editable_get_text(GTK_EDITABLE(A.init_so));
    const char *so2 = gtk_editable_get_text(GTK_EDITABLE(A.init_so2));
    const char *up = gtk_editable_get_text(GTK_EDITABLE(A.init_user));
    const char *up2 = gtk_editable_get_text(GTK_EDITABLE(A.init_user2));
    const char *wrong = !*so || !*up        ? "Type both PINs, each twice."
                      : strcmp(so, so2)     ? "The two entries of the SO PIN differ."
                      : strcmp(up, up2)     ? "The two entries of the user PIN differ."
                      :                       NULL;
    if (wrong) { clear_init_pins(); status(wrong); return; }

    struct job *j = g_new0(struct job, 1);
    j->kind = J_TOKEN_INIT;
    j->slot = sl->id;
    j->label = g_strdup(label);
    j->so_pin_len = strlen(so);
    j->so_pin = g_malloc(j->so_pin_len);
    memcpy(j->so_pin, so, j->so_pin_len);
    j->pin_len = strlen(up);
    j->pin = g_malloc(j->pin_len);
    memcpy(j->pin, up, j->pin_len);
    clear_init_pins();

    if (!sl->has_token) {
        status(running_text(J_TOKEN_INIT));
        start(j);
        return;
    }
    GtkAlertDialog *d = gtk_alert_dialog_new("Re-initialise slot %lu (\"%s\")?",
                                             sl->id, sl->label);
    gtk_alert_dialog_set_detail(d, seen_empty
        ? "This token was empty when this window last listed it. C_InitToken destroys "
          "whatever another program has put on it since. This is not undone."
        : "C_InitToken destroys every object on the token: every key, a CA's included. "
          "This is not undone.");
    const char *const buttons[] = { "Cancel", "Destroy and re-initialise", NULL };
    gtk_alert_dialog_set_buttons(d, buttons);
    gtk_alert_dialog_set_cancel_button(d, 0);
    gtk_alert_dialog_set_default_button(d, 0);
    gtk_alert_dialog_choose(d, GTK_WINDOW(A.win), NULL, on_init_answered, j);
    g_object_unref(d);
}

static void on_keygen(GtkWidget *w, gpointer ud) {
    (void)w; (void)ud;
    if (A.busy || !A.logged_in) return;
    const char *label = gtk_editable_get_text(GTK_EDITABLE(A.label_entry));
    if (!label || !*label) { status("Give the key pair a label."); return; }
    struct job *j = g_new0(struct job, 1);
    j->kind = J_KEYGEN;
    j->session = A.session;
    j->label = g_strdup(label);
    j->operator_mode = A.operator_mode;
    /* One list: the signature algorithms, then the secret keys. */
    int sel = (int)gtk_drop_down_get_selected(GTK_DROP_DOWN(A.keygen_alg));
    j->alg = sel < PKIOPS_ALG_COUNT ? sel : -1;
    j->skey = sel < PKIOPS_ALG_COUNT ? -1 : sel - PKIOPS_ALG_COUNT;
    char msg[96];
    if (j->skey >= 0)
        snprintf(msg, sizeof msg, "Generating a %s secret key...",
                 pkiops_skey_name((enum pkiops_skey)j->skey));
    else
        snprintf(msg, sizeof msg, "Generating a %s key pair...",
                 pkiops_alg_name((enum pkiops_alg)j->alg));
    status(msg);
    start(j);
}

/* --- the Certificates tab ------------------------------------------------- */

static const char *chosen_key(GtkWidget *drop) {
    GtkStringObject *o = gtk_drop_down_get_selected_item(GTK_DROP_DOWN(drop));
    return o ? gtk_string_object_get_string(o) : NULL;
}

/* --- deleting objects (docs/fhsm-crypt-plan.md stage 0) ------------------ */

static void on_object_selected(GtkListBox *box, GtkListBoxRow *row, gpointer ud) {
    (void)box; (void)ud;
    if (A.closing) return;          /* the list empties itself as it is destroyed */
    update_sensitivity();
    int idx = row ? gtk_list_box_row_get_index(row) : -1;
    if (idx < 0 || (size_t)idx >= A.n_objs || !A.logged_in) {
        gtk_label_set_text(GTK_LABEL(A.attr_view), "");
        return;
    }
    if (A.busy) {                   /* one call into the module at a time */
        gtk_label_set_text(GTK_LABEL(A.attr_view), "Busy: select the row again in a moment.");
        return;
    }
    struct job *j = g_new0(struct job, 1);
    j->kind = J_ATTRS;
    j->session = A.session;
    j->object = A.objs[idx].handle;
    gtk_label_set_text(GTK_LABEL(A.attr_view), "Reading the attributes...");
    /* Not start(): that takes the focus off whatever has it, so that an entry
     * turning insensitive gets its focus-out -- and here what has the focus is
     * the list, whose arrow keys should keep moving through it. */
    A.busy = 1;
    update_sensitivity();
    GTask *t = g_task_new(NULL, NULL, job_done, NULL);
    g_task_set_task_data(t, j, job_free);
    g_task_run_in_thread(t, run_job);
    g_object_unref(t);
}

/* The confirmation: one tick box per object sharing the label, the clicked
 * one ticked, the others not. A private key, its public half and a
 * certificate usually go together, but which of them goes is the operator's
 * to say, and the window will not guess. */
struct del_ask {
    GtkWidget *win;
    GtkWidget **checks;
    pkiops_handle *handles;
    size_t n;
};

static void del_ask_free(gpointer p) {
    struct del_ask *d = p;
    g_free(d->checks);
    g_free(d->handles);
    g_free(d);
}

static void on_del_cancel(GtkButton *b, gpointer data) {
    (void)b;
    struct del_ask *d = data;
    gtk_window_destroy(GTK_WINDOW(d->win));
}

static void on_del_confirm(GtkButton *b, gpointer data) {
    (void)b;
    struct del_ask *d = data;
    pkiops_handle *pick = g_new(pkiops_handle, d->n ? d->n : 1);
    size_t n = 0;
    for (size_t i = 0; i < d->n; i++)
        if (gtk_check_button_get_active(GTK_CHECK_BUTTON(d->checks[i]))) pick[n++] = d->handles[i];
    gtk_window_destroy(GTK_WINDOW(d->win));      /* frees d */
    if (n == 0) { g_free(pick); status("Nothing ticked; nothing deleted."); return; }
    if (A.busy || !A.logged_in || A.closing) { g_free(pick); return; }
    struct job *j = g_new0(struct job, 1);
    j->kind = J_DELETE;
    j->session = A.session;
    j->operator_mode = A.operator_mode;
    j->del = pick;
    j->n_del = n;
    status(running_text(J_DELETE));
    start(j);
}

static void on_delete(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.logged_in) return;
    GtkListBoxRow *r = gtk_list_box_get_selected_row(GTK_LIST_BOX(A.keys_box));
    int idx = r ? gtk_list_box_row_get_index(r) : -1;
    if (idx < 0 || (size_t)idx >= A.n_objs) return;
    const struct pkiops_object *o = &A.objs[idx];

    /* Operator mode keeps the CA it works for: its key pair, and any
     * certificate on the token under the same label. No "delete anyway" --
     * exploration mode and fhsm-crypt remain for the exception, as for every
     * other refusal of this mode. */
    if (A.operator_mode && o->label[0]) {
        const char *ca = chosen_key(A.op_key_drop);
        if (ca && !strcmp(ca, o->label)) {
            char msg[200];
            snprintf(msg, sizeof msg, "Refused in operator mode: \"%s\" is the CA's key. "
                     "Leave operator mode to delete it.", o->label);
            status(msg);
            return;
        }
    }

    struct del_ask *d = g_new0(struct del_ask, 1);
    size_t cap = 0;
    for (size_t i = 0; i < A.n_objs; i++)
        if ((size_t)idx == i || (o->label[0] && !strcmp(A.objs[i].label, o->label))) cap++;
    d->checks = g_new0(GtkWidget *, cap);
    d->handles = g_new0(pkiops_handle, cap);

    d->win = gtk_window_new();
    gtk_window_set_title(GTK_WINDOW(d->win), "Delete from the token");
    gtk_window_set_transient_for(GTK_WINDOW(d->win), GTK_WINDOW(A.win));
    gtk_window_set_modal(GTK_WINDOW(d->win), TRUE);
    gtk_window_set_resizable(GTK_WINDOW(d->win), FALSE);
    g_object_set_data_full(G_OBJECT(d->win), "del-ask", d, del_ask_free);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_start(box, 16);
    gtk_widget_set_margin_end(box, 16);
    gtk_widget_set_margin_top(box, 16);
    gtk_widget_set_margin_bottom(box, 16);

    /* Escaped: a label is whatever its creator typed, markup included. */
    char *head = o->label[0]
        ? g_markup_printf_escaped("<b>Delete objects labelled \xe2\x80\x9c%s\xe2\x80\x9d?</b>", o->label)
        : g_markup_printf_escaped("<b>Delete object %lu?</b>", o->handle);
    GtkWidget *h = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(h), head);
    g_free(head);
    gtk_label_set_xalign(GTK_LABEL(h), 0.0f);
    gtk_box_append(GTK_BOX(box), h);
    GtkWidget *note = gtk_label_new(
        "Nothing deleted from a token comes back. Tick what to delete: the object "
        "you selected is ticked, the others sharing its label are not.");
    gtk_label_set_wrap(GTK_LABEL(note), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(note), 56);
    gtk_label_set_xalign(GTK_LABEL(note), 0.0f);
    gtk_box_append(GTK_BOX(box), note);

    for (size_t i = 0; i < A.n_objs; i++) {
        if (!((size_t)idx == i || (o->label[0] && !strcmp(A.objs[i].label, o->label)))) continue;
        char t[160];
        snprintf(t, sizeof t, "%s, object %lu%s%s", pkiops_obj_class_name(A.objs[i].cls),
                 A.objs[i].handle, A.objs[i].id[0] ? ", CKA_ID " : "", A.objs[i].id);
        GtkWidget *c = gtk_check_button_new_with_label(t);
        gtk_check_button_set_active(GTK_CHECK_BUTTON(c), (size_t)idx == i);
        gtk_box_append(GTK_BOX(box), c);
        d->checks[d->n] = c;
        d->handles[d->n] = A.objs[i].handle;
        d->n++;
    }

    GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_halign(buttons, GTK_ALIGN_END);
    gtk_widget_set_margin_top(buttons, 8);
    GtkWidget *cancel = gtk_button_new_with_label("Cancel");
    g_signal_connect(cancel, "clicked", G_CALLBACK(on_del_cancel), d);
    GtkWidget *go = gtk_button_new_with_label("Delete");
    gtk_widget_add_css_class(go, "destructive-action");
    g_signal_connect(go, "clicked", G_CALLBACK(on_del_confirm), d);
    gtk_box_append(GTK_BOX(buttons), cancel);
    gtk_box_append(GTK_BOX(buttons), go);
    gtk_box_append(GTK_BOX(box), buttons);

    gtk_window_set_child(GTK_WINDOW(d->win), box);
    gtk_window_set_default_widget(GTK_WINDOW(d->win), cancel);
    gtk_window_present(GTK_WINDOW(d->win));
    gtk_widget_grab_focus(cancel);
}

/* An entry's text, or NULL when it is empty: an optional field left blank. */
static char *text_or_null(GtkWidget *entry) {
    const char *t = gtk_editable_get_text(GTK_EDITABLE(entry));
    return t && *t ? g_strdup(t) : NULL;
}

/* The save dialog answered: run the job, or drop it if the operator
 * cancelled. */
static void on_saved(GObject *src, GAsyncResult *res, gpointer data) {
    struct job *j = data;
    GFile *f = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(src), res, NULL);
    char *path = f ? g_file_get_path(f) : NULL;
    if (f) g_object_unref(f);
    if (!path) { job_free(j); return; }
    if (A.closing || !A.logged_in) { g_free(path); job_free(j); return; }
    j->out_path = path;
    j->session = A.session;
    status(running_text(j->kind));
    start(j);
}

static void ask_where_named(struct job *j, const char *name) {
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, "Save as");
    gtk_file_dialog_set_initial_name(d, name);
    gtk_file_dialog_save(d, GTK_WINDOW(A.win), NULL, on_saved, j);
    g_object_unref(d);
}

/* "stem.pem" or "stem.der", by the job's format. */
static void ask_where(struct job *j, const char *stem) {
    char name[64];
    snprintf(name, sizeof name, "%s.%s", stem, j->pem ? "pem" : "der");
    ask_where_named(j, name);
}

/* What every signing operation needs: a key, and the format. NULL, with the
 * reason in the status line, when there is no key to sign with. The format is
 * the Certificates tab's; the Revocation tab sets its own. */
static struct job *cert_job(enum job_kind kind, GtkWidget *key_drop) {
    if (A.busy || !A.logged_in) return NULL;
    const char *key = chosen_key(key_drop);
    if (!key) {
        status("No private key on this token to sign with. Generate a key pair first.");
        return NULL;
    }
    struct job *j = g_new0(struct job, 1);
    j->kind = kind;
    j->label = g_strdup(key);
    j->pem = gtk_check_button_get_active(GTK_CHECK_BUTTON(A.pem_check));
    return j;
}

static void on_csr(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    const char *subject = gtk_editable_get_text(GTK_EDITABLE(A.subject_entry));
    if (!subject || !*subject) { status("Give the request a subject."); return; }
    struct job *j = cert_job(J_CSR, A.key_drop);
    if (!j) return;
    j->subject = g_strdup(subject);
    ask_where(j, "request");
}

static void on_root(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    const char *subject = gtk_editable_get_text(GTK_EDITABLE(A.subject_entry));
    if (!subject || !*subject) { status("Give the root a subject."); return; }
    struct job *j = cert_job(J_ROOT, A.key_drop);
    if (!j) return;
    j->subject = g_strdup(subject);
    j->serial = (long)gtk_spin_button_get_value(GTK_SPIN_BUTTON(A.serial_spin));
    j->days = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(A.root_days_spin));
    ask_where(j, "root");
}

/* One URL per line; blank lines ignored. At most eight, as fhsm-ca allows. */
static char **crl_urls(GtkWidget *view, int *too_many) {
    GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(view));
    GtkTextIter s, e;
    gtk_text_buffer_get_bounds(b, &s, &e);
    char *all = gtk_text_buffer_get_text(b, &s, &e, FALSE);
    char **lines = g_strsplit(all, "\n", -1);
    g_free(all);
    GPtrArray *out = g_ptr_array_new();
    for (char **l = lines; *l; l++) {
        char *t = g_strstrip(*l);
        if (*t) g_ptr_array_add(out, g_strdup(t));
    }
    g_strfreev(lines);
    *too_many = out->len > 8;
    if (out->len == 0) { g_ptr_array_free(out, TRUE); return NULL; }
    g_ptr_array_add(out, NULL);
    return (char **)g_ptr_array_free(out, FALSE);
}

static void on_issue(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (!A.ca_path)  { status("Choose the CA's certificate."); return; }
    if (!A.csr_path) { status("Choose the request to sign."); return; }
    int too_many = 0;
    char **urls = crl_urls(A.crl_view, &too_many);
    if (too_many) { g_strfreev(urls); status("At most 8 CRL URLs."); return; }
    struct job *j = cert_job(J_ISSUE, A.key_drop);
    if (!j) { g_strfreev(urls); return; }
    j->crl_urls = urls;
    j->ca_path = g_strdup(A.ca_path);
    j->csr_path = g_strdup(A.csr_path);
    j->subject = text_or_null(A.issue_subject_entry);
    j->san = text_or_null(A.san_entry);
    j->profile = gtk_drop_down_get_selected(GTK_DROP_DOWN(A.profile_drop)) == 1
               ? FHSM_CERT_OCSP_RESPONDER : FHSM_CERT_END_ENTITY;
    j->days = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(A.issue_days_spin));
    ask_where(j, "certificate");
}

/* A delegated responder defaults to 30 days, as in fhsm-ca; an end entity to
 * 365. Choosing the profile resets the days; the operator can change them. */
static void on_profile_changed(GObject *o, GParamSpec *ps, gpointer days_spin) {
    (void)ps;
    int responder = gtk_drop_down_get_selected(GTK_DROP_DOWN(o)) == 1;
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(days_spin), responder ? 30 : 365);
}

static void on_picked(GObject *src, GAsyncResult *res, gpointer data) {
    GtkWidget *btn = data;
    GFile *f = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(src), res, NULL);
    char *path = f ? g_file_get_path(f) : NULL;
    if (f) g_object_unref(f);
    if (!path || A.closing) { g_free(path); return; }
    /* Each file button carries the path it sets; see file_button. */
    char **slot = g_object_get_data(G_OBJECT(btn), "path-slot");
    g_free(*slot);
    *slot = path;
    char *base = g_path_get_basename(path);
    gtk_button_set_label(GTK_BUTTON(btn), base);
    g_free(base);
    gtk_widget_set_tooltip_text(btn, path);
    update_sensitivity();
}

static void on_pick(GtkButton *b, gpointer title) {
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, title);
    gtk_file_dialog_open(d, GTK_WINDOW(A.win), NULL, on_picked, b);
    g_object_unref(d);
}

/* --- the Revocation tab --------------------------------------------------- */

static void on_db_picked(GObject *src, GAsyncResult *res, gpointer data) {
    (void)data;
    GFile *f = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(src), res, NULL);
    char *path = f ? g_file_get_path(f) : NULL;
    if (f) g_object_unref(f);
    if (!path || A.closing || A.busy) { g_free(path); return; }
    g_free(A.db_path);
    A.db_path = path;
    char *base = g_path_get_basename(path);
    gtk_button_set_label(GTK_BUTTON(A.db_btn), base);
    g_free(base);
    gtk_widget_set_tooltip_text(A.db_btn, path);
    struct job *j = g_new0(struct job, 1);
    j->kind = J_DB_LOAD;
    j->db_path = g_strdup(path);
    start(j);
}

static void on_db_open(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, "The revocation database");
    gtk_file_dialog_open(d, GTK_WINDOW(A.win), NULL, on_db_picked, NULL);
    g_object_unref(d);
}

/* A new database is a name, not a file: like fhsm-ca, the file is created by
 * the first revocation. A name that already exists is refused rather than
 * emptied, whatever the save dialog said about replacing it -- an emptied
 * database signs a list that leaves out every revocation it held. */
static void on_db_named(GObject *src, GAsyncResult *res, gpointer data) {
    (void)data;
    GFile *f = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(src), res, NULL);
    char *path = f ? g_file_get_path(f) : NULL;
    if (f) g_object_unref(f);
    if (!path || A.closing || A.busy) { g_free(path); return; }
    if (g_file_test(path, G_FILE_TEST_EXISTS)) {
        char msg[1200];
        snprintf(msg, sizeof msg, "%s already exists, and was left as it is. Open it "
                 "instead: a new database is never written over an existing file.", path);
        status(msg);
        g_free(path);
        return;
    }
    g_free(A.db_path);
    A.db_path = path;
    char *base = g_path_get_basename(path);
    gtk_button_set_label(GTK_BUTTON(A.db_btn), base);
    g_free(base);
    gtk_widget_set_tooltip_text(A.db_btn, path);
    clear_list(A.db_list);
    list_add(A.db_list, "(nothing revoked)");
    gtk_label_set_text(GTK_LABEL(A.db_info),
                       "New: the file is created by the first revocation recorded.");
    status(NULL);
    update_sensitivity();
}

static void on_db_new(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, "A new revocation database");
    gtk_file_dialog_set_initial_name(d, "revocations.db");
    gtk_file_dialog_save(d, GTK_WINDOW(A.win), NULL, on_db_named, NULL);
    g_object_unref(d);
}

/* Index 0 is "no reason"; the rest are the names fhsm_rev_reason_code knows. */
static const char *const reasons[] = {
    "(no reason given)", "unspecified", "keyCompromise", "cACompromise",
    "affiliationChanged", "superseded", "cessationOfOperation",
    "certificateHold", "privilegeWithdrawn", "aACompromise", NULL
};

static void on_revoke_answered(GObject *src, GAsyncResult *res, gpointer data) {
    struct job *j = data;
    int choice = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(src), res, NULL);
    if (choice != 1 || A.closing || A.busy || !A.db_path) { job_free(j); return; }
    status("Recording the revocation...");
    start(j);
}

static void on_revoke(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.db_path) return;
    const char *serial = gtk_editable_get_text(GTK_EDITABLE(A.serial_entry));
    if (!serial || !*serial) { status("Type the serial to revoke, in hex."); return; }
    guint ri = gtk_drop_down_get_selected(GTK_DROP_DOWN(A.reason_drop));
    int reason = ri == 0 || ri >= G_N_ELEMENTS(reasons) - 1
               ? -1 : fhsm_rev_reason_code(reasons[ri]);
    if (reason == -2) { status("Unknown reason."); return; }

    struct job *j = g_new0(struct job, 1);
    j->kind = J_REVOKE;
    j->db_path = g_strdup(A.db_path);
    j->serial_hex = g_strdup(serial);
    j->reason = reason;
    j->date = text_or_null(A.date_entry);

    /* Revoking is not undone from here: the line has to be removed by hand.
     * The command line trusts its user; a window asks once. */
    GtkAlertDialog *d = gtk_alert_dialog_new("Revoke serial %s?", serial);
    gtk_alert_dialog_set_detail(d,
        "This records the revocation in the database. It is not undone from here: "
        "the line would have to be removed by hand. Nothing is signed until a CRL "
        "is published.");
    const char *const buttons[] = { "Cancel", "Revoke", NULL };
    gtk_alert_dialog_set_buttons(d, buttons);
    gtk_alert_dialog_set_cancel_button(d, 0);
    gtk_alert_dialog_set_default_button(d, 0);
    gtk_alert_dialog_choose(d, GTK_WINDOW(A.win), NULL, on_revoke_answered, j);
    g_object_unref(d);
}

static void on_crl(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (!A.rv_ca_path) { status("Choose the CA's certificate."); return; }
    struct job *j = cert_job(J_CRL, A.rv_key_drop);
    if (!j) return;
    j->pem = gtk_check_button_get_active(GTK_CHECK_BUTTON(A.crl_pem_check));
    j->ca_path = g_strdup(A.rv_ca_path);
    j->db_path = g_strdup(A.db_path);
    j->days = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(A.crl_days_spin));
    ask_where(j, "crl");
}

static void on_ocsp(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (!A.rv_ca_path) { status("Choose the CA's certificate."); return; }
    if (!A.req_path)   { status("Choose the OCSP request to answer."); return; }
    struct job *j = cert_job(J_OCSP, A.rv_key_drop);
    if (!j) return;
    j->pem = 0;                     /* an OCSP response is DER, as fhsm-ca writes it */
    j->ca_path = g_strdup(A.rv_ca_path);
    j->db_path = g_strdup(A.db_path);
    j->req_path = g_strdup(A.req_path);
    j->responder_path = A.responder_path ? g_strdup(A.responder_path) : NULL;
    j->days = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(A.ocsp_days_spin));
    ask_where(j, "response");
}

static void on_responder_clear(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    g_free(A.responder_path);
    A.responder_path = NULL;
    gtk_button_set_label(GTK_BUTTON(A.responder_btn), "None: the CA answers");
    gtk_widget_set_tooltip_text(A.responder_btn, NULL);
}

/* "From certificate...": the serial read off the certificate file rather than
 * typed. Issued serials are 160 random bits; a hand-copied one is how a
 * revocation lands on a number no certificate carries. Read on the main
 * thread -- one small file, no module involved. */
static void on_serial_cert_picked(GObject *src, GAsyncResult *res, gpointer entry) {
    GFile *f = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(src), res, NULL);
    char *path = f ? g_file_get_path(f) : NULL;
    if (f) g_object_unref(f);
    if (!path || A.closing) { g_free(path); return; }
    uint8_t *der = NULL; size_t n = 0;
    struct p11_err e;
    char *hex = NULL;
    if (read_der(path, &der, &n, &e)) {
        status_err("Reading the certificate", &e);
    } else if (!(hex = cert_serial_hex(der, n))) {
        char msg[1200];
        snprintf(msg, sizeof msg, "%s is not a certificate.", path);
        status(msg);
    } else {
        gtk_editable_set_text(GTK_EDITABLE(entry), hex);
        status(NULL);
    }
    g_free(hex);
    g_free(der);
    g_free(path);
}

static void on_serial_from_cert(GtkButton *b, gpointer entry) {
    (void)b;
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, "The certificate to revoke");
    gtk_file_dialog_open(d, GTK_WINDOW(A.win), NULL, on_serial_cert_picked, entry);
    g_object_unref(d);
}

/* --- the Signing tab ------------------------------------------------------ */

/* "data.bin" + ".sig": the name the save dialog proposes. */
static char *named_after_data(const char *suffix) {
    char *base = g_path_get_basename(A.sg_data_path);
    char *name = g_strconcat(base, suffix, NULL);
    g_free(base);
    return name;
}

/* The file to check was chosen: run the job, or drop it. */
static void on_input_picked(GObject *src, GAsyncResult *res, gpointer data) {
    struct job *j = data;
    GFile *f = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(src), res, NULL);
    char *path = f ? g_file_get_path(f) : NULL;
    if (f) g_object_unref(f);
    if (!path || A.closing || A.busy || (j->kind == J_VERIFY && !A.logged_in)) {
        g_free(path);
        job_free(j);
        return;
    }
    j->in_path = path;
    j->session = A.session;
    status(running_text(j->kind));
    start(j);
}

static void ask_input(struct job *j, const char *title) {
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, title);
    gtk_file_dialog_open(d, GTK_WINDOW(A.win), NULL, on_input_picked, j);
    g_object_unref(d);
}

static void on_sign(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (!A.sg_data_path) { status("Choose the data first."); return; }
    struct job *j = cert_job(J_SIGN, A.sg_key_drop);
    if (!j) return;
    j->pem = 0;
    j->data_path = g_strdup(A.sg_data_path);
    char *name = named_after_data(".sig");
    ask_where_named(j, name);
    g_free(name);
}

static void on_verify(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (!A.sg_data_path) { status("Choose the data first."); return; }
    struct job *j = cert_job(J_VERIFY, A.sg_key_drop);
    if (!j) return;
    j->data_path = g_strdup(A.sg_data_path);
    ask_input(j, "The signature to check");
}

static void on_cms_sign(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (!A.sg_data_path) { status("Choose the data first."); return; }
    if (!A.sg_cert_path) { status("Choose the signer's certificate."); return; }
    struct job *j = cert_job(J_CMS_SIGN, A.sg_key_drop);
    if (!j) return;
    j->pem = 0;                     /* written as DER, as fhsm-sign writes it */
    j->data_path = g_strdup(A.sg_data_path);
    j->cert_path = g_strdup(A.sg_cert_path);
    char *name = named_after_data(".p7s");
    ask_where_named(j, name);
    g_free(name);
}

static void on_cms_verify(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.sg_data_path) return;
    struct job *j = g_new0(struct job, 1);
    j->kind = J_CMS_VERIFY;
    j->data_path = g_strdup(A.sg_data_path);
    ask_input(j, "The CMS to check");
}

/* --- expert mode: actions ----------------------------------------------- */

/* A job carrying the expert sessions as they are now, with room for one more. */
static struct job *x_job(enum job_kind k) {
    struct job *j = g_new0(struct job, 1);
    j->kind = k;
    j->xs = g_new0(pkiops_handle, A.n_x_sess + 1);
    memcpy(j->xs, A.x_sess, A.n_x_sess * sizeof *j->xs);
    j->n_xs = A.n_x_sess;
    return j;
}

/* The session selected in the list, or -1. */
static int x_selected(pkiops_handle *out) {
    GtkListBoxRow *r = gtk_list_box_get_selected_row(GTK_LIST_BOX(A.x_sess_list));
    int i = r ? gtk_list_box_row_get_index(r) : -1;
    if (i < 0 || (size_t)i >= A.n_x_sess) return -1;
    *out = A.x_sess[i];
    return 0;
}

/* A PIN field's text, copied into memory this program owns, and the field
 * cleared at once. NULL for an empty field: a protected authentication path
 * takes no PIN. */
static uint8_t *x_take_pin(GtkWidget *entry, size_t *len) {
    const char *t = gtk_editable_get_text(GTK_EDITABLE(entry));
    size_t n = t ? strlen(t) : 0;
    uint8_t *p = n ? g_malloc(n) : NULL;
    if (n) memcpy(p, t, n);
    gtk_editable_set_text(GTK_EDITABLE(entry), "");
    *len = n;
    return p;
}

static void x_clear_pins(void) {
    gtk_editable_set_text(GTK_EDITABLE(A.x_old_pin), "");
    gtk_editable_set_text(GTK_EDITABLE(A.x_new_pin), "");
    gtk_editable_set_text(GTK_EDITABLE(A.x_new_pin2), "");
    gtk_editable_set_text(GTK_EDITABLE(A.x_init_pin), "");
    gtk_editable_set_text(GTK_EDITABLE(A.x_init_pin2), "");
}

static void on_x_answered(GObject *src, GAsyncResult *res, gpointer data) {
    struct job *j = data;
    int choice = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(src), res, NULL);
    if (choice != 1 || A.closing || A.busy || !A.loaded) { job_free(j); return; }
    status("Working...");
    start(j);
}

/* Every call that changes the token asks once, naming the call. */
static void x_confirm(struct job *j, const char *question, const char *detail,
                      const char *button) {
    GtkAlertDialog *d = gtk_alert_dialog_new("%s", question);
    gtk_alert_dialog_set_detail(d, detail);
    const char *const buttons[] = { "Cancel", button, NULL };
    gtk_alert_dialog_set_buttons(d, buttons);
    gtk_alert_dialog_set_cancel_button(d, 0);
    gtk_alert_dialog_set_default_button(d, 0);
    gtk_alert_dialog_choose(d, GTK_WINDOW(A.win), NULL, on_x_answered, j);
    g_object_unref(d);
}

static void on_x_module(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.loaded) return;
    struct job *j = g_new0(struct job, 1);
    j->kind = J_X_MODULE;
    status("Reading the module, its slots and tokens...");
    start(j);
}

static void on_x_mechs(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.loaded) return;
    pkiops_handle slot;
    if (x_slot_of(A.x_mech_slot, &slot)) {
        status("Choose a slot first; Read the module lists them.");
        return;
    }
    struct job *j = g_new0(struct job, 1);
    j->kind = J_X_MECHS;
    j->slot = slot;
    status("Listing the mechanisms...");
    start(j);
}

static void on_x_open(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.loaded) return;
    if (A.n_x_sess >= G_N_ELEMENTS(A.x_sess)) {
        status("This window keeps at most 64 expert sessions: close some first.");
        return;
    }
    struct job *j = x_job(J_X_OPEN);
    if (x_slot_of(A.x_sess_slot, &j->slot)) {
        job_free(j);
        status("Choose a slot first.");
        return;
    }
    j->rw = gtk_check_button_get_active(GTK_CHECK_BUTTON(A.x_sess_rw));
    start(j);
}

static void on_x_refresh(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.loaded) return;
    start(x_job(J_X_REFRESH));
}

/* Log in, log out, close: on the selected session. */
static void on_x_session_call(GtkWidget *w, gpointer kind) {
    (void)w;
    if (A.busy || !A.loaded) return;
    pkiops_handle s;
    if (x_selected(&s)) {
        if (GPOINTER_TO_INT(kind) == J_X_LOGIN)
            gtk_editable_set_text(GTK_EDITABLE(A.x_pin), "");
        status("Select a session in the list first.");
        return;
    }
    struct job *j = x_job((enum job_kind)GPOINTER_TO_INT(kind));
    j->target = s;
    if (j->kind == J_X_LOGIN) {
        static const unsigned long types[] = { 1UL, 0UL, 2UL };   /* user, SO, context */
        guint t = gtk_drop_down_get_selected(GTK_DROP_DOWN(A.x_user_type));
        j->user_type = types[t < G_N_ELEMENTS(types) ? t : 0];
        j->pin = x_take_pin(A.x_pin, &j->pin_len);
    }
    start(j);
}

static void on_x_close_all(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.loaded) return;
    struct job *j = x_job(J_X_CLOSE_ALL);
    if (x_slot_of(A.x_sess_slot, &j->slot)) {
        job_free(j);
        status("Choose a slot first.");
        return;
    }
    char q[96];
    snprintf(q, sizeof q, "C_CloseAllSessions on slot %lu?", (unsigned long)j->slot);
    x_confirm(j, q, "Every session on the slot closes, whichever program or tab opened "
              "it -- the Token tab's included -- and the token is logged out.",
              "Close them all");
}

/* C_SetPIN: the PIN of whoever is logged in on the selected session, or the
 * user's in a public session. The new PIN is typed twice. */
static void on_x_set_pin(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.loaded) return;
    pkiops_handle s;
    if (x_selected(&s)) { x_clear_pins(); status("Select a session in the list first."); return; }
    const char *n1 = gtk_editable_get_text(GTK_EDITABLE(A.x_new_pin));
    const char *n2 = gtk_editable_get_text(GTK_EDITABLE(A.x_new_pin2));
    if (!*n1) { x_clear_pins(); status("Type the new PIN, twice."); return; }
    if (strcmp(n1, n2)) { x_clear_pins(); status("The two entries of the new PIN differ."); return; }
    struct job *j = x_job(J_X_SET_PIN);
    j->target = s;
    j->pin = x_take_pin(A.x_old_pin, &j->pin_len);
    j->new_pin = x_take_pin(A.x_new_pin, &j->new_pin_len);
    x_clear_pins();
    char q[96];
    snprintf(q, sizeof q, "C_SetPIN on session %lu?", (unsigned long)s);
    x_confirm(j, q, "Changes the PIN of whoever is logged in on this session -- the "
              "user's if nobody is. Whoever uses the old PIN is refused from now on.",
              "Change the PIN");
}

/* C_InitPIN: the Security Officer, logged in on the selected session, sets
 * the user PIN. */
static void on_x_init_pin(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.loaded) return;
    pkiops_handle s;
    if (x_selected(&s)) { x_clear_pins(); status("Select a session in the list first."); return; }
    const char *n1 = gtk_editable_get_text(GTK_EDITABLE(A.x_init_pin));
    const char *n2 = gtk_editable_get_text(GTK_EDITABLE(A.x_init_pin2));
    if (!*n1) { x_clear_pins(); status("Type the new user PIN, twice."); return; }
    if (strcmp(n1, n2)) { x_clear_pins(); status("The two entries of the user PIN differ."); return; }
    struct job *j = x_job(J_X_INIT_PIN);
    j->target = s;
    j->new_pin = x_take_pin(A.x_init_pin, &j->new_pin_len);
    x_clear_pins();
    char q[96];
    snprintf(q, sizeof q, "C_InitPIN on session %lu?", (unsigned long)s);
    x_confirm(j, q, "Sets the user PIN, whatever it was. The Security Officer must be "
              "logged in on this session; the module refuses otherwise.",
              "Set the user PIN");
}

/* --- expert mode, stage 2: objects, actions ----------------------------- */

/* The Objects tab works on the session selected in the Sessions tab, and says
 * which. */
static void x_session_label(void) {
    pkiops_handle s;
    char t[120];
    if (x_selected(&s)) snprintf(t, sizeof t, "No session: select one in the Sessions tab.");
    else snprintf(t, sizeof t, "On session %lu, selected in the Sessions tab.", (unsigned long)s);
    gtk_label_set_text(GTK_LABEL(A.x_obj_session), t);
    if (A.x_op_session) gtk_label_set_text(GTK_LABEL(A.x_op_session), t);
    if (A.x_io_session) gtk_label_set_text(GTK_LABEL(A.x_io_session), t);
}

static void on_x_sess_selected(GtkListBox *box, GtkListBoxRow *row, gpointer ud) {
    (void)box; (void)row; (void)ud;
    if (A.closing || A.x_quiet) return;
    x_session_label();
}

/* A text view's whole text, g_malloc'd. */
static char *x_view_text(GtkWidget *view) {
    GtkTextBuffer *b = gtk_text_view_get_buffer(GTK_TEXT_VIEW(view));
    GtkTextIter s0, s1;
    gtk_text_buffer_get_bounds(b, &s0, &s1);
    return gtk_text_buffer_get_text(b, &s0, &s1, FALSE);
}

/* The template typed in `view`, or a status line saying where it is wrong. */
static int x_view_tmpl(GtkWidget *view, struct p11_tmpl *t, const char *what) {
    char *text = x_view_text(view);
    char err[300];
    int rc = p11_tmpl_parse(text, t, err, sizeof err);
    OPENSSL_cleanse(text, strlen(text));
    g_free(text);
    if (rc) {
        char msg[400];
        snprintf(msg, sizeof msg, "%s: %s", what, err);
        status(msg);
    }
    return rc;
}

/* A job for the selected session, carrying the last search so that a change
 * can show its effect. */
static struct job *x_obj_job(enum job_kind k) {
    pkiops_handle s;
    if (x_selected(&s)) { status("Select a session in the Sessions tab first."); return NULL; }
    struct job *j = g_new0(struct job, 1);
    j->kind = k;
    j->target = s;
    j->secrets = gtk_check_button_get_active(GTK_CHECK_BUTTON(A.x_secrets));
    char err[300];
    if (A.x_last_find && p11_tmpl_parse(A.x_last_find, &j->find_tmpl, err, sizeof err))
        p11_tmpl_free(&j->find_tmpl);
    return j;
}

/* The object selected in the list, or -1. */
static int x_obj_selected(pkiops_handle *out) {
    GtkListBoxRow *r = gtk_list_box_get_selected_row(GTK_LIST_BOX(A.x_obj_list));
    int i = r ? gtk_list_box_row_get_index(r) : -1;
    if (i < 0 || (size_t)i >= A.n_x_objs) return -1;
    *out = A.x_objs[i];
    return 0;
}

static void on_x_find(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.loaded) return;
    struct job *j = x_obj_job(J_X_FIND);
    if (!j) return;
    p11_tmpl_free(&j->find_tmpl);
    if (x_view_tmpl(A.x_find_view, &j->find_tmpl, "The search template")) { job_free(j); return; }
    g_free(A.x_last_find);
    A.x_last_find = x_view_text(A.x_find_view);
    status("Searching...");
    start(j);
}

/* Selecting an object reads its attributes; not through start(), so that the
 * list keeps the focus and its arrow keys, as in the Token tab. */
static void x_read_selected(void) {
    pkiops_handle o;
    if (A.busy || x_obj_selected(&o)) return;
    struct job *j = x_obj_job(J_X_ATTRS);
    if (!j) return;
    j->object = o;
    x_show_attrs("Reading the attributes, one by one...");
    A.busy = 1;
    update_sensitivity();
    GTask *t = g_task_new(NULL, NULL, job_done, NULL);
    g_task_set_task_data(t, j, job_free);
    g_task_run_in_thread(t, run_job);
    g_object_unref(t);
}

static void on_x_obj_selected(GtkListBox *box, GtkListBoxRow *row, gpointer ud) {
    (void)box; (void)row; (void)ud;
    if (A.closing || A.x_quiet) return;
    if (A.busy) { x_show_attrs("Busy: select the row again in a moment."); return; }
    x_read_selected();
}

static void on_x_secrets(GtkCheckButton *c, gpointer ud) {
    (void)c; (void)ud;
    if (A.closing) return;
    x_read_selected();
}

static void on_x_size(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.loaded) return;
    pkiops_handle o;
    if (x_obj_selected(&o)) { status("Select an object in the list first."); return; }
    struct job *j = x_obj_job(J_X_SIZE);
    if (!j) return;
    j->object = o;
    start(j);
}

/* Set, copy, create, destroy: each asks once, naming the call and what it
 * acts on. */
static void on_x_change(GtkButton *b, gpointer kind) {
    (void)b;
    if (A.busy || !A.loaded) return;
    enum job_kind k = (enum job_kind)GPOINTER_TO_INT(kind);
    pkiops_handle o = 0;
    if (k != J_X_CREATE && x_obj_selected(&o)) { status("Select an object in the list first."); return; }
    struct job *j = x_obj_job(k);
    if (!j) return;
    j->object = o;
    if (k != J_X_DESTROY && x_view_tmpl(A.x_edit_view, &j->tmpl, "The template")) {
        job_free(j);
        return;
    }
    if (k == J_X_SET_ATTR && j->tmpl.n == 0) {
        job_free(j);
        status("C_SetAttributeValue: type the attributes to set in the template first.");
        return;
    }
    char q[120], d[400];
    switch (k) {
    case J_X_SET_ATTR:
        snprintf(q, sizeof q, "C_SetAttributeValue on object %lu?", (unsigned long)o);
        snprintf(d, sizeof d, "%zu attribute(s) of the template are written to the object. "
                 "The module refuses what the standard or the object forbids.", j->tmpl.n);
        x_confirm(j, q, d, "Set the attributes");
        break;
    case J_X_COPY:
        snprintf(q, sizeof q, "C_CopyObject on object %lu?", (unsigned long)o);
        snprintf(d, sizeof d, "A new object, with the attributes of object %lu and the %zu "
                 "of the template in place of its own.", (unsigned long)o, j->tmpl.n);
        x_confirm(j, q, d, "Copy");
        break;
    case J_X_CREATE:
        snprintf(q, sizeof q, "C_CreateObject from the template?");
        snprintf(d, sizeof d, "A new object with the %zu attribute(s) of the template. With "
                 "CKA_TOKEN true it stays on the token; without, it lasts as long as the "
                 "session.", j->tmpl.n);
        x_confirm(j, q, d, "Create");
        break;
    case J_X_DESTROY:
        snprintf(q, sizeof q, "C_DestroyObject on object %lu?", (unsigned long)o);
        x_confirm(j, q, "The object is destroyed. Nothing destroyed on a token comes back.",
                  "Destroy");
        break;
    default:
        job_free(j);
        break;
    }
}

/* --- expert mode, stage 3: operations, actions -------------------------- */

/* The rows the chosen operation takes, and what they are called for it. */
static void on_x_op_changed(GObject *o, GParamSpec *ps, gpointer ud) {
    (void)o; (void)ps; (void)ud;
    guint op = gtk_drop_down_get_selected(GTK_DROP_DOWN(A.x_op_drop));
    if (op >= XO_COUNT) return;
    const struct x_opdef *d = &XOPS[op];
    for (int r = 0; r < XR_N; r++) {
        gboolean on = (d->rows & (1u << r)) != 0;
        gtk_widget_set_visible(A.x_op_lbl[r], on);
        gtk_widget_set_visible(A.x_op_fld[r], on);
    }
    if (d->key)  gtk_label_set_text(GTK_LABEL(A.x_op_lbl[2]), d->key);
    if (d->data) gtk_label_set_text(GTK_LABEL(A.x_op_lbl[4]), d->data);
    if (d->tmpl) gtk_label_set_text(GTK_LABEL(A.x_op_lbl[6]), d->tmpl);
    if (d->mech_hint) gtk_entry_set_placeholder_text(GTK_ENTRY(A.x_op_mech), d->mech_hint);
}

/* The mechanism typed: its name, its number, and the fields its parameter
 * takes. */
static void on_x_mech_changed(GtkEditable *ed, gpointer ud) {
    (void)ud;
    char name[128];
    snprintf(name, sizeof name, "%s", gtk_editable_get_text(ed));
    g_strstrip(name);
    unsigned long type;
    char t[300];
    char *end = NULL;
    int named = name[0] && !p11_ckm_parse(name, &type);
    int numbered = 0;
    if (name[0] && !named) {
        type = strtoul(name, &end, 0);
        numbered = end && end != name && !*end;
    }
    if (!name[0]) {
        snprintf(t, sizeof t, "A name, CKM_AES_GCM or AES_GCM, or a number. The Module tab "
                 "lists the slot's mechanisms.");
    } else if (named) {
        snprintf(t, sizeof t, "%s (0x%lx). %s", p11_ckm_name(type), type, p11_mech_help(type));
    } else if (numbered) {
        const char *nm = p11_ckm_name(type);
        snprintf(t, sizeof t, "%s (0x%lx). %s", nm ? nm : "a mechanism this window does not name",
                 type, p11_mech_help(type));
    } else {
        snprintf(t, sizeof t, "\"%s\" is not a mechanism this window names: type its number.", name);
    }
    gtk_label_set_text(GTK_LABEL(A.x_op_help), t);
}

/* The object selected in the Objects tab, into a key field. */
static void on_x_use_selected(GtkButton *b, gpointer entry) {
    (void)b;
    pkiops_handle o;
    if (x_obj_selected(&o)) { status("Select an object in the Objects tab first."); return; }
    char t[32];
    snprintf(t, sizeof t, "%lu", (unsigned long)o);
    gtk_editable_set_text(GTK_EDITABLE(entry), t);
}

static int x_handle_of(GtkWidget *entry, const char *what, pkiops_handle *out) {
    const char *t = gtk_editable_get_text(GTK_EDITABLE(entry));
    char *end = NULL;
    unsigned long v = t && *t ? strtoul(t, &end, 0) : 0;
    if (!t || !*t || !end || *end) {
        char msg[200];
        snprintf(msg, sizeof msg, "%s: type the object's handle, or take the one selected in "
                 "the Objects tab.", what);
        status(msg);
        return -1;
    }
    *out = (pkiops_handle)v;
    return 0;
}

static int x_bytes_of(GtkWidget *view, const char *what, uint8_t **out, size_t *len) {
    char *text = x_view_text(view);
    char err[300];
    int rc = p11_bytes_parse(text, out, len, err, sizeof err);
    OPENSSL_cleanse(text, strlen(text));
    g_free(text);
    if (rc) {
        char msg[400];
        snprintf(msg, sizeof msg, "%s: %s", what, err);
        status(msg);
    }
    return rc;
}

static void on_x_run(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.loaded) return;
    guint op = gtk_drop_down_get_selected(GTK_DROP_DOWN(A.x_op_drop));
    if (op >= XO_COUNT) return;
    const struct x_opdef *d = &XOPS[op];
    pkiops_handle s;
    if (x_selected(&s)) { status("Select a session in the Sessions tab first."); return; }
    struct job *j = g_new0(struct job, 1);
    j->kind = J_X_OP;
    j->target = s;
    j->x_op = (int)op;
    int bad = 0;
    if (d->rows & XR_MECH) {
        char *params = x_view_text(A.x_op_params);
        char err[300];
        if (p11_mech_parse(gtk_editable_get_text(GTK_EDITABLE(A.x_op_mech)), params, &j->mech,
                           err, sizeof err)) {
            char msg[400];
            snprintf(msg, sizeof msg, "The mechanism: %s", err);
            status(msg);
            bad = 1;
        }
        OPENSSL_cleanse(params, strlen(params));
        g_free(params);
    }
    if (!bad && (d->rows & XR_KEY))  bad = x_handle_of(A.x_op_key, d->key, &j->object);
    if (!bad && (d->rows & XR_KEY2)) bad = x_handle_of(A.x_op_key2, "The key to wrap", &j->key2);
    if (!bad && (d->rows & XR_DATA)) bad = x_bytes_of(A.x_op_data, d->data, &j->data, &j->data_len);
    if (!bad && (d->rows & XR_SIG))  bad = x_bytes_of(A.x_op_sig, "The signature", &j->sig, &j->sig_len);
    if (!bad && (d->rows & XR_TMPL)) bad = x_view_tmpl(A.x_op_tmpl, &j->tmpl, d->tmpl);
    if (!bad && (d->rows & XR_TMPL2)) bad = x_view_tmpl(A.x_op_tmpl2, &j->tmpl2, "The private key template");
    if (bad) { job_free(j); return; }
    if (d->rows & XR_CHUNK)
        j->chunk = (size_t)gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(A.x_op_chunk));
    if (d->rows & XR_RAND)
        j->rand_len = (size_t)gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(A.x_op_rand));
    if (d->creates) {
        char q[120], det[300];
        snprintf(q, sizeof q, "%s with %s?", d->call, p11_ckm_name(j->mech.type)
                 ? p11_ckm_name(j->mech.type) : "this mechanism");
        snprintf(det, sizeof det, "A new object, from the template. With CKA_TOKEN true it "
                 "stays on the token; without, it lasts as long as the session.");
        x_confirm(j, q, det, "Run");
        return;
    }
    status("Working...");
    start(j);
}

static void on_x_op_saved(GObject *src, GAsyncResult *res, gpointer data) {
    (void)data;
    GFile *f = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(src), res, NULL);
    char *path = f ? g_file_get_path(f) : NULL;
    if (f) g_object_unref(f);
    if (!path || A.closing) { g_free(path); return; }
    struct p11_err e;
    if (!A.x_op_out_len) {
        status("Nothing to save: the last operation gave no bytes.");
    } else if (write_out(path, A.x_op_out, A.x_op_out_len, 0, NULL, &e)) {
        status_err("Save output", &e);
    } else {
        char *msg = g_strdup_printf("%zu bytes written to %s.", A.x_op_out_len, path);
        status(msg);
        g_free(msg);
    }
    g_free(path);
}

static void on_x_op_save(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (!A.x_op_out_len) { status("Nothing to save: the last operation gave no bytes."); return; }
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, "Save the output");
    gtk_file_dialog_set_initial_name(d, "output.bin");
    gtk_file_dialog_save(d, GTK_WINDOW(A.win), NULL, on_x_op_saved, NULL);
    g_object_unref(d);
}

/* --- expert mode, stage 4: import and export, actions -------------------- */

static void on_x_io_kind(GObject *o, GParamSpec *ps, gpointer ud) {
    (void)o; (void)ps; (void)ud;
    int p12 = gtk_drop_down_get_selected(GTK_DROP_DOWN(A.x_io_kind)) == XI_P12;
    gtk_widget_set_visible(A.x_io_pass_lbl, p12);
    gtk_widget_set_visible(A.x_io_pass, p12);
    gtk_widget_set_visible(A.x_io_sens, p12);
    gtk_widget_set_visible(A.x_io_extr, p12);
}

static void on_x_import(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.loaded) return;
    pkiops_handle s;
    if (x_selected(&s)) { status("Select a session in the Sessions tab first."); return; }
    if (!A.x_io_path) { status("Choose the file to import first."); return; }
    int kind = (int)gtk_drop_down_get_selected(GTK_DROP_DOWN(A.x_io_kind));
    struct job *j = g_new0(struct job, 1);
    j->kind = J_X_IMPORT;
    j->target = s;
    j->x_io = kind;
    j->in_path = g_strdup(A.x_io_path);
    const char *id_text = gtk_editable_get_text(GTK_EDITABLE(A.x_io_id));
    if (id_text && *id_text) {
        char err[300];
        if (p11_bytes_parse(id_text, &j->xid, &j->xid_len, err, sizeof err)) {
            char msg[400];
            snprintf(msg, sizeof msg, "CKA_ID: %s", err);
            status(msg);
            job_free(j);
            return;
        }
    }
    const char *label = gtk_editable_get_text(GTK_EDITABLE(A.x_io_label));
    j->label = g_strdup(label ? label : "");
    j->x_token = gtk_check_button_get_active(GTK_CHECK_BUTTON(A.x_io_token));
    j->x_sens = gtk_check_button_get_active(GTK_CHECK_BUTTON(A.x_io_sens));
    j->x_extr = gtk_check_button_get_active(GTK_CHECK_BUTTON(A.x_io_extr));
    if (kind == XI_P12) j->pin = x_take_pin(A.x_io_pass, &j->pin_len);
    static const char *const what[3] = {
        "C_CreateObject, three times: a private key, a public key, a certificate?",
        "C_CreateObject: a certificate?", "C_CreateObject: a public key?" };
    char det[300];
    snprintf(det, sizeof det, "%s, under the label \"%s\". %s",
             j->x_token ? "On the token" : "For as long as the session lasts (CKA_TOKEN false)",
             j->label, kind == XI_P12 && !j->x_sens
             ? "The private key not sensitive: its values can be read back." : "");
    x_confirm(j, what[kind < 0 || kind > 2 ? 0 : kind], det, "Import");
}

static void on_x_export_picked(GObject *src, GAsyncResult *res, gpointer data) {
    struct job *j = data;
    GFile *f = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(src), res, NULL);
    char *path = f ? g_file_get_path(f) : NULL;
    if (f) g_object_unref(f);
    if (!path || A.closing || A.busy || !A.loaded) { g_free(path); job_free(j); return; }
    j->out_path = path;
    status("Exporting...");
    start(j);
}

static void on_x_export(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.loaded) return;
    pkiops_handle s, o;
    if (x_selected(&s)) { status("Select a session in the Sessions tab first."); return; }
    if (x_handle_of(A.x_io_obj, "The object to export", &o)) return;
    struct job *j = g_new0(struct job, 1);
    j->kind = J_X_EXPORT;
    j->target = s;
    j->object = o;
    j->pem = gtk_check_button_get_active(GTK_CHECK_BUTTON(A.x_io_pem));
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, "Export to");
    gtk_file_dialog_set_initial_name(d, j->pem ? "exported.pem" : "exported.der");
    gtk_file_dialog_save(d, GTK_WINDOW(A.win), NULL, on_x_export_picked, j);
    g_object_unref(d);
}

/* --- operator mode ------------------------------------------------------- */

/* Exploration, operator, expert: the selector at the top. Expert mode keeps
 * exploration's tabs and adds its own; operator mode swaps the middle ones. */
static void on_mode(GObject *o, GParamSpec *ps, gpointer ud) {
    (void)ps; (void)ud;
    guint m = gtk_drop_down_get_selected(GTK_DROP_DOWN(o));
    int op = m == 1, ex = m == 2;
    A.operator_mode = op;
    gtk_widget_set_visible(A.page_certs, !op);
    gtk_widget_set_visible(A.page_revocation, !op);
    gtk_widget_set_visible(A.page_op_ca, op);
    gtk_widget_set_visible(A.page_op_issue, op);
    gtk_widget_set_visible(A.page_op_revoke, op);
    gtk_widget_set_visible(A.page_x_module, ex);
    gtk_widget_set_visible(A.page_x_sessions, ex);
    gtk_widget_set_visible(A.page_x_objects, ex);
    gtk_widget_set_visible(A.page_x_ops, ex);
    gtk_widget_set_visible(A.page_x_io, ex);
    gtk_window_set_title(GTK_WINDOW(A.win), op ? "fhsm-gui \xe2\x80\x94 operator"
                                          : ex ? "fhsm-gui \xe2\x80\x94 expert"
                                               : "fhsm-gui \xe2\x80\x94 exploration");
    refresh_crl_status();
    status(op ? "Operator mode: guided steps for one CA, and refusals where the "
                "command line trusts its user. The command-line tools are unchanged."
         : ex ? "Expert mode: the module's own answers, call by call, in the Module, "
                "Sessions, Objects, Operations and Import / export tabs. Nothing is refused "
                "on the module's behalf."
              : "Exploration mode: every operation, with the command line's defaults "
                "and none of operator mode's refusals.");
}

static void on_op_db_picked(GObject *src, GAsyncResult *res, gpointer data) {
    (void)data;
    GFile *f = gtk_file_dialog_open_finish(GTK_FILE_DIALOG(src), res, NULL);
    char *path = f ? g_file_get_path(f) : NULL;
    if (f) g_object_unref(f);
    if (!path || A.closing) { g_free(path); return; }
    /* Read once now, so a database that cannot be read is refused here and
     * not at the first revocation. */
    fhsm_rev_db_t d;
    struct p11_err e;
    if (db_load_e(path, &d, &e)) { status_err("Reading the database", &e); g_free(path); return; }
    char msg[1200];
    snprintf(msg, sizeof msg, "Database %s: %zu revoked, last CRL number %llu.",
             path, d.n, d.crl_number);
    fhsm_rev_db_free(&d);
    g_free(A.op_db_path);
    A.op_db_path = path;
    set_file_label(A.op_db_btn, path);
    status(msg);
}

static void on_op_db_open(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, "The CA's revocation database");
    gtk_file_dialog_open(d, GTK_WINDOW(A.win), NULL, on_op_db_picked, NULL);
    g_object_unref(d);
}

/* As in the Revocation tab: a new database is a name, and a name that exists
 * is refused rather than emptied. */
static void on_op_db_named(GObject *src, GAsyncResult *res, gpointer data) {
    (void)data;
    GFile *f = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(src), res, NULL);
    char *path = f ? g_file_get_path(f) : NULL;
    if (f) g_object_unref(f);
    if (!path || A.closing) { g_free(path); return; }
    if (g_file_test(path, G_FILE_TEST_EXISTS)) {
        char msg[1200];
        snprintf(msg, sizeof msg, "%s already exists, and was left as it is. Open it "
                 "instead: a new database is never written over an existing file.", path);
        status(msg);
        g_free(path);
        return;
    }
    g_free(A.op_db_path);
    A.op_db_path = path;
    set_file_label(A.op_db_btn, path);
    status("New database: the file is created by the first revocation, or the first CRL.");
}

static void on_op_db_new(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, "A new revocation database");
    gtk_file_dialog_set_initial_name(d, "revocations.db");
    gtk_file_dialog_save(d, GTK_WINDOW(A.win), NULL, on_op_db_named, NULL);
    g_object_unref(d);
}

/* Where the CRL is published: the file a web server serves at the CRL URLs.
 * Choosing it writes nothing; publishing replaces it, atomically. */
static void on_op_crl_chosen(GObject *src, GAsyncResult *res, gpointer data) {
    (void)data;
    GFile *f = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(src), res, NULL);
    char *path = f ? g_file_get_path(f) : NULL;
    if (f) g_object_unref(f);
    if (!path || A.closing) { g_free(path); return; }
    g_free(A.op_crl_path);
    A.op_crl_path = path;
    set_file_label(A.op_crl_btn, path);
    refresh_crl_status();
}

static void on_op_crl_choose(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, "Where the CRL is published");
    gtk_file_dialog_set_initial_name(d, "ca.crl");
    gtk_file_dialog_save(d, GTK_WINDOW(A.win), NULL, on_op_crl_chosen, NULL);
    g_object_unref(d);
}

/* A job for the CA set on the CA tab: its key and certificate, and its
 * database when the job needs one. NULL, saying what is missing, otherwise. */
static struct job *op_job(enum job_kind kind, int need_db) {
    if (A.busy || !A.logged_in) return NULL;
    const char *key = chosen_key(A.op_key_drop);
    const char *missing = !key                     ? "the CA's key"
                        : !A.op_ca_path            ? "the CA's certificate"
                        : need_db && !A.op_db_path ? "the revocation database"
                        : !A.op_crl_path           ? "where the CRL is published"
                        :                            NULL;
    if (missing) {
        char msg[200];
        snprintf(msg, sizeof msg, "Set %s on the CA tab first.", missing);
        status(msg);
        return NULL;
    }
    struct job *j = g_new0(struct job, 1);
    j->kind = kind;
    j->operator_mode = 1;
    j->label = g_strdup(key);
    j->ca_path = g_strdup(A.op_ca_path);
    if (A.op_db_path) j->db_path = g_strdup(A.op_db_path);
    return j;
}

static void on_op_new_ca(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (A.busy || !A.logged_in) return;
    const char *label = gtk_editable_get_text(GTK_EDITABLE(A.op_new_label));
    const char *subject = gtk_editable_get_text(GTK_EDITABLE(A.op_new_subject));
    if (!label || !*label)     { status("Give the CA's key a label."); return; }
    if (!subject || !*subject) { status("Give the CA a subject."); return; }
    struct job *j = g_new0(struct job, 1);
    j->kind = J_NEW_CA;
    j->operator_mode = 1;
    j->label = g_strdup(label);
    j->subject = g_strdup(subject);
    j->days = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(A.op_new_days));
    j->alg = (int)gtk_drop_down_get_selected(GTK_DROP_DOWN(A.op_new_alg));
    j->pem = 1;
    char *name = g_strconcat(label, "-root.pem", NULL);
    ask_where_named(j, name);
    g_free(name);
}

static void on_op_issue(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (!A.op_csr_path) { status("Choose the request to sign."); return; }
    int too_many = 0;
    char **urls = crl_urls(A.op_urls_view, &too_many);
    /* The refusals. A certificate without a revocation pointer cannot be
     * revoked in any way a verifier notices; one whose pointer leads to no
     * list, or to an expired one, fails every verifier that checks. */
    if (!urls) {
        status("Refused: no CRL URL is set on the CA tab. A certificate without a "
               "revocation pointer cannot be revoked in any way a verifier will notice.");
        return;
    }
    if (too_many) { g_strfreev(urls); status("At most 8 CRL URLs."); return; }
    char crl_text[1200];
    enum crl_state cs = crl_state_of(A.op_crl_path, crl_text, sizeof crl_text);
    if (A.op_crl_path && cs != CRL_FRESH && cs != CRL_DUE) {
        char msg[1400];
        snprintf(msg, sizeof msg, "Refused: %s A certificate issued now would point at "
                 "a list verifiers cannot use. Publish a CRL on the Revoke tab first.",
                 crl_text);
        status(msg);
        g_strfreev(urls);
        return;
    }
    struct job *j = op_job(J_ISSUE, 0);
    if (!j) { g_strfreev(urls); return; }
    j->crl_urls = urls;
    j->csr_path = g_strdup(A.op_csr_path);
    j->subject = text_or_null(A.op_subject);
    j->san = text_or_null(A.op_san);
    j->profile = gtk_drop_down_get_selected(GTK_DROP_DOWN(A.op_profile)) == 1
               ? FHSM_CERT_OCSP_RESPONDER : FHSM_CERT_END_ENTITY;
    j->days = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(A.op_days));
    j->pem = 1;
    ask_where(j, "certificate");
}

static void on_op_revoke_answered(GObject *src, GAsyncResult *res, gpointer data) {
    struct job *j = data;
    int choice = gtk_alert_dialog_choose_finish(GTK_ALERT_DIALOG(src), res, NULL);
    if (choice != 1 || A.closing || A.busy || !A.logged_in) { job_free(j); return; }
    j->session = A.session;
    status("Recording the revocation, then publishing the CRL...");
    start(j);
}

static void on_op_revoke(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    const char *serial = gtk_editable_get_text(GTK_EDITABLE(A.op_serial));
    if (!serial || !*serial) { status("Type the serial to revoke, in hex."); return; }
    guint ri = gtk_drop_down_get_selected(GTK_DROP_DOWN(A.op_reason));
    int reason = ri == 0 || ri >= G_N_ELEMENTS(reasons) - 1
               ? -1 : fhsm_rev_reason_code(reasons[ri]);
    if (reason == -2) { status("Unknown reason."); return; }
    struct job *j = op_job(J_REVOKE_PUBLISH, 1);
    if (!j) return;
    j->serial_hex = g_strdup(serial);
    j->reason = reason;
    j->out_path = g_strdup(A.op_crl_path);
    j->pem = 0;                     /* a published CRL is served as DER */
    j->days = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(A.op_crl_days));

    GtkAlertDialog *d = gtk_alert_dialog_new("Revoke serial %s, and publish?", serial);
    gtk_alert_dialog_set_detail(d,
        "This records the revocation and publishes a new CRL at once, replacing the "
        "published file. The revocation is not undone from here.");
    const char *const buttons[] = { "Cancel", "Revoke and publish", NULL };
    gtk_alert_dialog_set_buttons(d, buttons);
    gtk_alert_dialog_set_cancel_button(d, 0);
    gtk_alert_dialog_set_default_button(d, 0);
    gtk_alert_dialog_choose(d, GTK_WINDOW(A.win), NULL, on_op_revoke_answered, j);
    g_object_unref(d);
}

/* Publishing again before the list expires is the routine that keeps every
 * certificate of this CA checkable. */
static void on_op_publish(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    struct job *j = op_job(J_CRL, 1);
    if (!j) return;
    j->out_path = g_strdup(A.op_crl_path);
    j->pem = 0;
    j->session = A.session;
    j->days = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(A.op_crl_days));
    status(running_text(J_CRL));
    start(j);
}

static void on_clear_log(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(A.log_view)), "", 0);
}

static gboolean on_close(GtkWindow *w, gpointer ud) {
    (void)w; (void)ud;
    if (A.busy) return TRUE;            /* let the running call finish first */
    /* From here the window is being destroyed. Its list boxes still emit
     * row-selected as they empty, and lines already queued for the log still
     * arrive: both must find the flag set and leave the widgets alone. The
     * log goes off first, so these last calls queue nothing. */
    A.closing = 1;
    pkiops_set_call_log(NULL, NULL);
    if (A.logged_in) pkiops_session_close(A.session);
    if (A.loaded) pkiops_unload();
    return FALSE;
}

/* --- the window ---------------------------------------------------------- */

static GtkWidget *heading(const char *text) {
    GtkWidget *l = gtk_label_new(NULL);
    char *m = g_markup_printf_escaped("<b>%s</b>", text);
    gtk_label_set_markup(GTK_LABEL(l), m);
    g_free(m);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_widget_set_margin_top(l, 8);
    return l;
}

static GtkWidget *scrolled(GtkWidget *child, int min_height) {
    GtkWidget *s = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(s), child);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(s), min_height);
    gtk_widget_set_vexpand(s, TRUE);
    return s;
}

/* A labelled row of a form. */
static void form_row(GtkWidget *grid, int r, const char *label, GtkWidget *w) {
    GtkWidget *l = gtk_label_new(label);
    gtk_label_set_xalign(GTK_LABEL(l), 1.0f);
    gtk_grid_attach(GTK_GRID(grid), l, 0, r, 1, 1);
    gtk_widget_set_hexpand(w, TRUE);
    gtk_grid_attach(GTK_GRID(grid), w, 1, r, 1, 1);
}

/* A row whose field is taller than one line: the label at the top, level
 * with the field's first line, not centred on the whole height -- where it
 * read as belonging to the line below. */
static void form_row_top(GtkWidget *grid, int r, const char *label, GtkWidget *w) {
    GtkWidget *l = gtk_label_new(label);
    gtk_label_set_xalign(GTK_LABEL(l), 1.0f);
    gtk_widget_set_valign(l, GTK_ALIGN_START);
    gtk_widget_set_margin_top(l, 6);
    gtk_grid_attach(GTK_GRID(grid), l, 0, r, 1, 1);
    gtk_widget_set_hexpand(w, TRUE);
    gtk_grid_attach(GTK_GRID(grid), w, 1, r, 1, 1);
}

/* A few lines of text to type, in a visible box: a GtkTextView has no border
 * of its own, and without one there is nothing to show where to click. */
static GtkWidget *text_box(GtkWidget **view, int lines, const char *tooltip) {
    *view = gtk_text_view_new();
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(*view), TRUE);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(*view), 6);
    gtk_text_view_set_right_margin(GTK_TEXT_VIEW(*view), 6);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(*view), 4);
    gtk_text_view_set_bottom_margin(GTK_TEXT_VIEW(*view), 4);
    GtkWidget *s = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(s), *view);
    gtk_scrolled_window_set_has_frame(GTK_SCROLLED_WINDOW(s), TRUE);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(s), GTK_POLICY_AUTOMATIC,
                                   GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(s), 22 * lines);
    gtk_widget_set_vexpand(s, FALSE);
    gtk_widget_set_tooltip_text(s, tooltip);
    return s;
}

static GtkWidget *form(void) {
    GtkWidget *g = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(g), 6);
    gtk_grid_set_column_spacing(GTK_GRID(g), 8);
    return g;
}

/* Every algorithm the tools offer, by the name they take, the composite
 * first: what a key pair is generated for. */
static GtkWidget *alg_drop(void) {
    GtkStringList *l = gtk_string_list_new(NULL);
    for (int i = 0; i < PKIOPS_ALG_COUNT; i++)
        gtk_string_list_append(l, pkiops_alg_name((enum pkiops_alg)i));
    GtkWidget *d = gtk_drop_down_new(G_LIST_MODEL(l), NULL);
    gtk_widget_set_tooltip_text(d,
        "Chosen once: everything signed with the key afterwards uses its algorithm. "
        "The composite exists only in PROFILE=all-mechanisms builds.");
    return d;
}

/* The Token tab's: every signature algorithm, then the secret keys
 * fhsm-crypt makes. Operator mode's Create a new CA keeps alg_drop: a CA
 * signs. */
static GtkWidget *keygen_drop(void) {
    GtkStringList *l = gtk_string_list_new(NULL);
    for (int i = 0; i < PKIOPS_ALG_COUNT; i++)
        gtk_string_list_append(l, pkiops_alg_name((enum pkiops_alg)i));
    for (int i = 0; i < PKIOPS_SKEY_COUNT; i++)
        gtk_string_list_append(l, pkiops_skey_name((enum pkiops_skey)i));
    GtkWidget *d = gtk_drop_down_new(G_LIST_MODEL(l), NULL);
    gtk_widget_set_tooltip_text(d,
        "Signature key pairs first; their algorithm is used for everything signed "
        "with them, and the composite exists only in PROFILE=all-mechanisms builds. "
        "Then aes128 and aes256, which encrypt and wrap, hmac, a 32-byte secret "
        "for MACs, and rsa-oaep, an RSA 3072 pair that encrypts with OAEP and cannot "
        "sign: sensitive, and never leave the token.");
    return d;
}

static GtkWidget *entry_with(const char *placeholder) {
    GtkWidget *e = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(e), placeholder);
    return e;
}

static GtkWidget *button_to(const char *text, GCallback cb, gpointer ud) {
    GtkWidget *b = gtk_button_new_with_label(text);
    g_signal_connect(b, "clicked", cb, ud);
    return b;
}

static GtkWidget *note_label(const char *text) {
    GtkWidget *l = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(l), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(l), TRUE);
    gtk_widget_add_css_class(l, "dim-label");
    return l;
}

/* A serial entry with its "From certificate..." button beside it. */
static GtkWidget *serial_row(GtkWidget *entry) {
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_hexpand(entry, TRUE);
    gtk_box_append(GTK_BOX(row), entry);
    gtk_box_append(GTK_BOX(row), button_to("From certificate\xe2\x80\xa6",
                                           G_CALLBACK(on_serial_from_cert), entry));
    return row;
}

/* A button that opens a file chooser and remembers the answer in *slot. */
static GtkWidget *file_button(const char *title, char **slot) {
    GtkWidget *b = button_to("Choose\xe2\x80\xa6", G_CALLBACK(on_pick), (gpointer)title);
    g_object_set_data(G_OBJECT(b), "path-slot", slot);
    return b;
}

/* Stage 2: requests, roots, issuance. */
static GtkWidget *cert_tab(void) {
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_start(page, 4);
    gtk_widget_set_margin_end(page, 8);

    GtkWidget *g = form();
    A.key_labels = gtk_string_list_new(NULL);
    A.key_drop = gtk_drop_down_new(G_LIST_MODEL(A.key_labels), NULL);
    form_row(g, 0, "Signing key", A.key_drop);
    A.pem_check = gtk_check_button_new_with_label("Write PEM (otherwise DER)");
    gtk_check_button_set_active(GTK_CHECK_BUTTON(A.pem_check), TRUE);
    form_row(g, 1, "Output", A.pem_check);
    gtk_box_append(GTK_BOX(page), g);

    gtk_box_append(GTK_BOX(page), heading("Request, or self-signed root"));
    g = form();
    A.subject_entry = entry_with("/C=FR/O=Simorgh Labs/CN=example");
    form_row(g, 0, "Subject", A.subject_entry);
    A.serial_spin = gtk_spin_button_new_with_range(1, 1e15, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(A.serial_spin), 1);
    form_row(g, 1, "Root serial", A.serial_spin);
    A.root_days_spin = gtk_spin_button_new_with_range(1, 36500, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(A.root_days_spin), 3650);
    form_row(g, 2, "Root days", A.root_days_spin);
    gtk_box_append(GTK_BOX(page), g);
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Make request\xe2\x80\xa6", G_CALLBACK(on_csr), NULL));
    gtk_box_append(GTK_BOX(row), button_to("Make self-signed root\xe2\x80\xa6", G_CALLBACK(on_root), NULL));
    gtk_box_append(GTK_BOX(page), row);

    gtk_box_append(GTK_BOX(page), heading("Issue a certificate"));
    g = form();
    A.ca_btn = file_button("The CA's certificate", &A.ca_path);
    form_row(g, 0, "CA certificate", A.ca_btn);
    A.csr_btn = file_button("The request to sign", &A.csr_path);
    form_row(g, 1, "Request", A.csr_btn);
    A.issue_subject_entry = entry_with("as requested");
    form_row(g, 2, "Subject", A.issue_subject_entry);
    A.san_entry = entry_with("DNS:example.org,IP:192.0.2.1");
    form_row(g, 3, "SAN", A.san_entry);
    GtkWidget *crl_box = text_box(&A.crl_view, 3,
        "Where this certificate's revocation list is published, one URL per line, "
        "at most 8. http://... or ldap://...?attribute; https is refused.");
    form_row_top(g, 4, "CRL URLs", crl_box);
    const char *const profiles[] = { "end-entity", "ocsp-responder (delegated)", NULL };
    A.profile_drop = gtk_drop_down_new_from_strings(profiles);
    form_row(g, 5, "Profile", A.profile_drop);
    A.issue_days_spin = gtk_spin_button_new_with_range(1, 36500, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(A.issue_days_spin), 365);
    form_row(g, 6, "Days", A.issue_days_spin);
    /* Connected once the spin button exists: it is the handler's data. */
    g_signal_connect(A.profile_drop, "notify::selected", G_CALLBACK(on_profile_changed),
                     A.issue_days_spin);
    gtk_box_append(GTK_BOX(page), g);
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Issue\xe2\x80\xa6", G_CALLBACK(on_issue), NULL));
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), note_label(
        "The request's proof of possession is checked before anything is signed. "
        "Extensions it asks for are ignored; the CA sets its own. The signing key "
        "above is the CA's."));

    A.cert_page = page;
    GtkWidget *s = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(s), page);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(s), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    return s;
}

/* Stage 3: the revocation database, CRLs, OCSP. */
static GtkWidget *revocation_tab(void) {
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_start(page, 4);
    gtk_widget_set_margin_end(page, 8);

    /* The database. */
    A.rv_db_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), gtk_label_new("Database"));
    A.db_btn = button_to("Open\xe2\x80\xa6", G_CALLBACK(on_db_open), NULL);
    gtk_widget_set_hexpand(A.db_btn, TRUE);
    gtk_box_append(GTK_BOX(row), A.db_btn);
    gtk_box_append(GTK_BOX(row), button_to("New\xe2\x80\xa6", G_CALLBACK(on_db_new), NULL));
    gtk_box_append(GTK_BOX(A.rv_db_box), row);
    A.db_list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(A.db_list), GTK_SELECTION_NONE);
    GtkWidget *db_scroll = scrolled(A.db_list, 110);
    gtk_widget_set_vexpand(db_scroll, FALSE);
    gtk_box_append(GTK_BOX(A.rv_db_box), db_scroll);
    A.db_info = note_label("Open a revocation database, or name a new one.");
    gtk_box_append(GTK_BOX(A.rv_db_box), A.db_info);
    gtk_box_append(GTK_BOX(page), A.rv_db_box);

    /* Recording a revocation: no key, no login. */
    A.rv_revoke_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_box_append(GTK_BOX(A.rv_revoke_box), heading("Revoke"));
    GtkWidget *g = form();
    A.serial_entry = entry_with("serial in hex, as the certificate carries it");
    form_row(g, 0, "Serial", serial_row(A.serial_entry));
    A.reason_drop = gtk_drop_down_new_from_strings(reasons);
    form_row(g, 1, "Reason", A.reason_drop);
    A.date_entry = entry_with("now, or YYYYMMDDHHMMSSZ (UTC)");
    form_row(g, 2, "Date", A.date_entry);
    gtk_box_append(GTK_BOX(A.rv_revoke_box), g);
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Record revocation\xe2\x80\xa6", G_CALLBACK(on_revoke), NULL));
    gtk_box_append(GTK_BOX(A.rv_revoke_box), row);
    gtk_box_append(GTK_BOX(A.rv_revoke_box), note_label(
        "Recording signs nothing and needs no login. A CRL is what tells verifiers."));
    gtk_box_append(GTK_BOX(page), A.rv_revoke_box);

    /* What signs: the CRL and OCSP answers. */
    A.rv_sign_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_box_append(GTK_BOX(A.rv_sign_box), heading("Sign with the token"));
    g = form();
    /* The same list of private keys as the Certificates tab; the model is
     * shared, so the drop-down takes a reference of its own. */
    A.rv_key_drop = gtk_drop_down_new(G_LIST_MODEL(g_object_ref(A.key_labels)), NULL);
    form_row(g, 0, "Signing key", A.rv_key_drop);
    A.rv_ca_btn = file_button("The CA's certificate", &A.rv_ca_path);
    form_row(g, 1, "CA certificate", A.rv_ca_btn);
    gtk_box_append(GTK_BOX(A.rv_sign_box), g);

    gtk_box_append(GTK_BOX(A.rv_sign_box), heading("Publish a CRL"));
    g = form();
    A.crl_days_spin = gtk_spin_button_new_with_range(1, 3650, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(A.crl_days_spin), 30);
    form_row(g, 0, "Days", A.crl_days_spin);
    A.crl_pem_check = gtk_check_button_new_with_label("Write PEM (otherwise DER)");
    form_row(g, 1, "Output", A.crl_pem_check);
    gtk_box_append(GTK_BOX(A.rv_sign_box), g);
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Sign CRL\xe2\x80\xa6", G_CALLBACK(on_crl), NULL));
    gtk_box_append(GTK_BOX(A.rv_sign_box), row);
    gtk_box_append(GTK_BOX(A.rv_sign_box), note_label(
        "The number advances and the database is saved before the list is written, "
        "so no number is ever published twice."));

    gtk_box_append(GTK_BOX(A.rv_sign_box), heading("Answer an OCSP request"));
    g = form();
    A.req_btn = file_button("The OCSP request", &A.req_path);
    form_row(g, 0, "Request", A.req_btn);
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    A.responder_btn = file_button("The delegated responder's certificate", &A.responder_path);
    gtk_button_set_label(GTK_BUTTON(A.responder_btn), "None: the CA answers");
    gtk_widget_set_hexpand(A.responder_btn, TRUE);
    gtk_box_append(GTK_BOX(row), A.responder_btn);
    gtk_box_append(GTK_BOX(row), button_to("Clear", G_CALLBACK(on_responder_clear), NULL));
    form_row(g, 1, "Responder", row);
    A.ocsp_days_spin = gtk_spin_button_new_with_range(1, 365, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(A.ocsp_days_spin), 7);
    form_row(g, 2, "Days", A.ocsp_days_spin);
    gtk_box_append(GTK_BOX(A.rv_sign_box), g);
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Answer\xe2\x80\xa6", G_CALLBACK(on_ocsp), NULL));
    gtk_box_append(GTK_BOX(A.rv_sign_box), row);
    gtk_box_append(GTK_BOX(A.rv_sign_box), note_label(
        "A delegated responder must carry extendedKeyUsage OCSPSigning and be issued "
        "by this CA; the signing key is then the delegate's. Certificates of another "
        "issuer are answered unknown, not good."));
    gtk_box_append(GTK_BOX(page), A.rv_sign_box);

    GtkWidget *s = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(s), page);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(s), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    return s;
}

/* Stage 4: detached signatures over files, raw and CMS. */
/* --- the Encryption tab (docs/fhsm-crypt-plan.md stage 5) ----------------- */

/* The save dialog answered for an encryption job. Encrypting for a
 * certificate needs no login, so this does not ask for one where on_saved
 * would; the other two do. */
static void on_env_saved(GObject *src, GAsyncResult *res, gpointer data) {
    struct job *j = data;
    GFile *f = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(src), res, NULL);
    char *path = f ? g_file_get_path(f) : NULL;
    if (f) g_object_unref(f);
    if (!path || A.closing || A.busy || (j->kind != J_ENC_CERT && !A.logged_in)) {
        g_free(path); job_free(j); return;
    }
    j->out_path = path;
    j->session = A.session;
    status(running_text(j->kind));
    start(j);
}

static void env_ask(struct job *j, const char *name) {
    GtkFileDialog *d = gtk_file_dialog_new();
    gtk_file_dialog_set_title(d, j->kind == J_DECRYPT ? "Decrypt into" : "Encrypt into");
    gtk_file_dialog_set_initial_name(d, name);
    gtk_file_dialog_save(d, GTK_WINDOW(A.win), NULL, on_env_saved, j);
    g_object_unref(d);
}

static struct job *env_job(enum job_kind kind) {
    if (A.busy || !A.en_data_path) return NULL;
    struct job *j = g_new0(struct job, 1);
    j->kind = kind;
    j->data_path = g_strdup(A.en_data_path);
    return j;
}

static void on_encrypt_key(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (!A.logged_in) return;
    const char *key = chosen_key(A.en_key_drop);
    if (!key) {
        status("No key on this token to encrypt for: generate an aes128, aes256 or "
               "rsa-oaep key on the Token tab, or encrypt for a certificate.");
        return;
    }
    struct job *j = env_job(J_ENCRYPT);
    if (!j) return;
    j->label = g_strdup(key);
    char *base = g_path_get_basename(A.en_data_path);
    char *name = g_strconcat(base, ".p7m", NULL);
    env_ask(j, name);
    g_free(name); g_free(base);
}

static void on_encrypt_cert(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (!A.en_cert_path) { status("Choose the recipient's certificate."); return; }
    struct job *j = env_job(J_ENC_CERT);
    if (!j) return;
    j->cert_path = g_strdup(A.en_cert_path);
    char *base = g_path_get_basename(A.en_data_path);
    char *name = g_strconcat(base, ".p7m", NULL);
    env_ask(j, name);
    g_free(name); g_free(base);
}

static void on_decrypt(GtkButton *b, gpointer ud) {
    (void)b; (void)ud;
    if (!A.logged_in) return;
    struct job *j = env_job(J_DECRYPT);
    if (!j) return;
    /* "x.p7m" suggests "x"; anything else, "x.decrypted". */
    char *base = g_path_get_basename(A.en_data_path);
    size_t n = strlen(base);
    char *name = n > 4 && !strcmp(base + n - 4, ".p7m") ? g_strndup(base, n - 4)
                                                        : g_strconcat(base, ".decrypted", NULL);
    env_ask(j, name);
    g_free(name); g_free(base);
}

static GtkWidget *encryption_tab(void) {
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_start(page, 4);
    gtk_widget_set_margin_end(page, 8);

    GtkWidget *g = form();
    form_row(g, 0, "File", file_button("The file to encrypt or decrypt", &A.en_data_path));
    gtk_box_append(GTK_BOX(page), g);
    gtk_box_append(GTK_BOX(page), note_label(
        "CMS AuthEnvelopedData, AES-256-GCM (RFC 5083, 5084), which openssl cms reads. "
        "The file is streamed, not held. An existing file is never written over: choose "
        "a new name. A file that does not authenticate when decrypted leaves nothing "
        "behind."));

    gtk_box_append(GTK_BOX(page), heading("For a key on the token"));
    A.en_key_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    g = form();
    A.enc_labels = gtk_string_list_new(NULL);
    A.en_key_drop = gtk_drop_down_new(G_LIST_MODEL(A.enc_labels), NULL);
    form_row(g, 0, "Key", A.en_key_drop);
    gtk_box_append(GTK_BOX(A.en_key_box), g);
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Encrypt for this key\xe2\x80\xa6",
                                           G_CALLBACK(on_encrypt_key), NULL));
    gtk_box_append(GTK_BOX(A.en_key_box), row);
    gtk_box_append(GTK_BOX(A.en_key_box), note_label(
        "An AES key wraps the file's content key itself; an rsa-oaep pair's public half "
        "encrypts it with RSA-OAEP. Either way the key that can open the file stays on "
        "the token."));
    gtk_box_append(GTK_BOX(page), A.en_key_box);

    gtk_box_append(GTK_BOX(page), heading("For the holder of a certificate"));
    g = form();
    form_row(g, 0, "Certificate", file_button("The recipient's certificate", &A.en_cert_path));
    gtk_box_append(GTK_BOX(page), g);
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    A.en_cert_btn = button_to("Encrypt for this certificate\xe2\x80\xa6",
                              G_CALLBACK(on_encrypt_cert), NULL);
    gtk_box_append(GTK_BOX(row), A.en_cert_btn);
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), note_label(
        "An RSA certificate, PEM or DER. Encrypting for someone needs only their public "
        "key: no token and no login."));

    gtk_box_append(GTK_BOX(page), heading("Decrypt"));
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    A.en_dec_btn = button_to("Decrypt\xe2\x80\xa6", G_CALLBACK(on_decrypt), NULL);
    gtk_box_append(GTK_BOX(row), A.en_dec_btn);
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), note_label(
        "The file names its recipients; the key on this token that opens it is found "
        "from there, and the status line says which one it was."));

    GtkWidget *sw = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(sw), page);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(sw), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    return sw;
}

static GtkWidget *signing_tab(void) {
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_start(page, 4);
    gtk_widget_set_margin_end(page, 8);

    A.sg_data_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    GtkWidget *g = form();
    form_row(g, 0, "Data", file_button("The data to sign or check", &A.sg_data_path));
    gtk_box_append(GTK_BOX(A.sg_data_box), g);
    gtk_box_append(GTK_BOX(A.sg_data_box), note_label(
        "Streamed in 1 MiB blocks and never held whole, so its size is not bounded "
        "by memory."));
    gtk_box_append(GTK_BOX(page), A.sg_data_box);

    /* Everything that needs the token. */
    A.sg_key_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    g = form();
    A.sg_key_drop = gtk_drop_down_new(G_LIST_MODEL(g_object_ref(A.key_labels)), NULL);
    form_row(g, 0, "Key", A.sg_key_drop);
    gtk_box_append(GTK_BOX(A.sg_key_box), g);

    gtk_box_append(GTK_BOX(A.sg_key_box), heading("Raw, detached"));
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Sign\xe2\x80\xa6", G_CALLBACK(on_sign), NULL));
    gtk_box_append(GTK_BOX(row), button_to("Verify\xe2\x80\xa6", G_CALLBACK(on_verify), NULL));
    gtk_box_append(GTK_BOX(A.sg_key_box), row);
    gtk_box_append(GTK_BOX(A.sg_key_box), note_label(
        "The signature is the bytes and nothing around them: it does not record which "
        "key or algorithm made it, so whoever verifies must be told. Signing uses the "
        "private key of this label, verifying the public one."));

    gtk_box_append(GTK_BOX(A.sg_key_box), heading("CMS (RFC 5652), detached"));
    g = form();
    form_row(g, 0, "Signer's certificate",
             file_button("The signer's certificate", &A.sg_cert_path));
    gtk_box_append(GTK_BOX(A.sg_key_box), g);
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Sign CMS\xe2\x80\xa6", G_CALLBACK(on_cms_sign), NULL));
    gtk_box_append(GTK_BOX(A.sg_key_box), row);
    gtk_box_append(GTK_BOX(page), A.sg_key_box);

    /* Checking a CMS needs neither the token nor a login. */
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    A.sg_cmsv_btn = button_to("Verify CMS\xe2\x80\xa6", G_CALLBACK(on_cms_verify), NULL);
    gtk_box_append(GTK_BOX(row), A.sg_cmsv_btn);
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), note_label(
        "A CMS carries the signer's certificate and says which algorithm made it, so "
        "checking one needs only the file and the data: no token, no login."));

    GtkWidget *s = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(s), page);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(s), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    return s;
}

static GtkWidget *scrolled_page(GtkWidget *page) {
    GtkWidget *s = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(s), page);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(s), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    return s;
}

static GtkWidget *op_page(void) {
    GtkWidget *page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_start(page, 4);
    gtk_widget_set_margin_end(page, 8);
    return page;
}

/* --- expert mode: the tabs ---------------------------------------------- */

/* A selectable, monospaced block of text, top-left aligned. */
static GtkWidget *x_text(GtkWidget **label) {
    *label = gtk_label_new("");
    gtk_label_set_selectable(GTK_LABEL(*label), TRUE);
    /* Wrapped, so a long line -- a module's description, a signature in hex
     * -- does not set the pane's width. */
    gtk_label_set_wrap(GTK_LABEL(*label), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(*label), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_xalign(GTK_LABEL(*label), 0.0f);
    gtk_label_set_yalign(GTK_LABEL(*label), 0.0f);
    gtk_widget_add_css_class(*label, "monospace");
    gtk_widget_set_margin_start(*label, 6);
    return *label;
}

static GtkWidget *x_slot_drop(void) {
    GtkWidget *d = gtk_drop_down_new(G_LIST_MODEL(g_object_ref(A.x_slot_names)), NULL);
    gtk_widget_set_hexpand(d, TRUE);
    return d;
}

static GtkWidget *x_module_tab(void) {
    GtkWidget *page = op_page();
    A.x_module_box = page;
    gtk_box_append(GTK_BOX(page), heading("The module, its slots and tokens"));
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Read the module", G_CALLBACK(on_x_module), NULL));
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), note_label(
        "C_GetInfo, then C_GetSlotInfo and C_GetTokenInfo for every slot: every field, "
        "and every flag by name. A function the module does not implement, or a call it "
        "refuses, is a line saying so."));
    gtk_box_append(GTK_BOX(page), scrolled(x_text(&A.x_module_view), 240));

    gtk_box_append(GTK_BOX(page), heading("Mechanisms"));
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    A.x_mech_slot = x_slot_drop();
    gtk_box_append(GTK_BOX(row), A.x_mech_slot);
    gtk_box_append(GTK_BOX(row), button_to("List mechanisms", G_CALLBACK(on_x_mechs), NULL));
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), scrolled(x_text(&A.x_mech_view), 240));
    return scrolled_page(page);
}

static GtkWidget *x_sessions_tab(void) {
    GtkWidget *page = op_page();
    A.x_sess_box = page;

    gtk_box_append(GTK_BOX(page), heading("Open a session"));
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    A.x_sess_slot = x_slot_drop();
    gtk_box_append(GTK_BOX(row), A.x_sess_slot);
    A.x_sess_rw = gtk_check_button_new_with_label("Read-write");
    gtk_check_button_set_active(GTK_CHECK_BUTTON(A.x_sess_rw), TRUE);
    gtk_box_append(GTK_BOX(row), A.x_sess_rw);
    gtk_box_append(GTK_BOX(row), button_to("C_OpenSession", G_CALLBACK(on_x_open), NULL));
    gtk_box_append(GTK_BOX(row), button_to("C_CloseAllSessions\xe2\x80\xa6",
                                           G_CALLBACK(on_x_close_all), NULL));
    gtk_box_append(GTK_BOX(page), row);

    gtk_box_append(GTK_BOX(page), heading("Sessions"));
    A.x_sess_list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(A.x_sess_list), GTK_SELECTION_SINGLE);
    g_signal_connect(A.x_sess_list, "row-selected", G_CALLBACK(on_x_sess_selected), NULL);
    gtk_box_append(GTK_BOX(page), scrolled(A.x_sess_list, 130));
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("C_GetSessionInfo", G_CALLBACK(on_x_refresh), NULL));
    gtk_box_append(GTK_BOX(row), button_to("C_CloseSession", G_CALLBACK(on_x_session_call),
                                           GINT_TO_POINTER(J_X_CLOSE)));
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), note_label(
        "These sessions are this tab's own, apart from the Token tab's. Every call "
        "below acts on the session selected here."));

    gtk_box_append(GTK_BOX(page), heading("Log in and out"));
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    const char *const types[] = { "CKU_USER", "CKU_SO", "CKU_CONTEXT_SPECIFIC", NULL };
    A.x_user_type = gtk_drop_down_new_from_strings(types);
    gtk_box_append(GTK_BOX(row), A.x_user_type);
    A.x_pin = gtk_password_entry_new();
    gtk_widget_set_hexpand(A.x_pin, TRUE);
    g_signal_connect(A.x_pin, "activate", G_CALLBACK(on_x_session_call),
                     GINT_TO_POINTER(J_X_LOGIN));
    gtk_box_append(GTK_BOX(row), A.x_pin);
    gtk_box_append(GTK_BOX(row), button_to("C_Login", G_CALLBACK(on_x_session_call),
                                           GINT_TO_POINTER(J_X_LOGIN)));
    gtk_box_append(GTK_BOX(row), button_to("C_Logout", G_CALLBACK(on_x_session_call),
                                           GINT_TO_POINTER(J_X_LOGOUT)));
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), note_label(
        "A login belongs to the token, not to one session: logging in or out here does "
        "it for every session on the token, the Token tab's included. An empty PIN is "
        "passed as none, for a protected authentication path."));

    gtk_box_append(GTK_BOX(page), heading("PINs"));
    GtkWidget *g = form();
    A.x_old_pin = gtk_password_entry_new();
    form_row(g, 0, "Current PIN", A.x_old_pin);
    A.x_new_pin = gtk_password_entry_new();
    form_row(g, 1, "New PIN", A.x_new_pin);
    A.x_new_pin2 = gtk_password_entry_new();
    form_row(g, 2, "New PIN again", A.x_new_pin2);
    gtk_box_append(GTK_BOX(page), g);
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("C_SetPIN\xe2\x80\xa6", G_CALLBACK(on_x_set_pin), NULL));
    gtk_box_append(GTK_BOX(page), row);
    g = form();
    A.x_init_pin = gtk_password_entry_new();
    form_row(g, 0, "New user PIN", A.x_init_pin);
    A.x_init_pin2 = gtk_password_entry_new();
    form_row(g, 1, "New user PIN again", A.x_init_pin2);
    gtk_box_append(GTK_BOX(page), g);
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("C_InitPIN\xe2\x80\xa6", G_CALLBACK(on_x_init_pin), NULL));
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), note_label(
        "C_SetPIN changes the PIN of whoever is logged in on the selected session. "
        "C_InitPIN needs the Security Officer logged in there, and sets the user PIN. "
        "Each PIN field is cleared as soon as it is read, and never reaches the log."));
    return scrolled_page(page);
}


/* Expert mode, stage 2: objects. */
static GtkWidget *x_objects_tab(void) {
    GtkWidget *page = op_page();
    A.x_obj_box = page;
    A.x_obj_session = note_label("No session: select one in the Sessions tab.");
    gtk_box_append(GTK_BOX(page), A.x_obj_session);

    gtk_box_append(GTK_BOX(page), heading("Find"));
    gtk_box_append(GTK_BOX(page), text_box(&A.x_find_view, 3,
        "One attribute per line, NAME = value -- for instance CKA_CLASS = CKO_PRIVATE_KEY, "
        "or CKA_LABEL = my key. Empty: every object the session can see."));
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("C_FindObjects", G_CALLBACK(on_x_find), NULL));
    gtk_box_append(GTK_BOX(page), row);
    A.x_obj_list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(A.x_obj_list), GTK_SELECTION_SINGLE);
    g_signal_connect(A.x_obj_list, "row-selected", G_CALLBACK(on_x_obj_selected), NULL);
    gtk_box_append(GTK_BOX(page), scrolled(A.x_obj_list, 130));

    gtk_box_append(GTK_BOX(page), heading("Attributes of the selected object"));
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    A.x_secrets = gtk_check_button_new_with_label("Read secret values");
    gtk_widget_set_tooltip_text(A.x_secrets,
        "On a private or secret key, CKA_VALUE, the private exponent, primes and "
        "coefficient are read only when this is ticked -- and the module gives them "
        "only for a key that is not sensitive. They are then shown here in hex.");
    g_signal_connect(A.x_secrets, "toggled", G_CALLBACK(on_x_secrets), NULL);
    gtk_box_append(GTK_BOX(row), A.x_secrets);
    gtk_box_append(GTK_BOX(row), button_to("C_GetObjectSize", G_CALLBACK(on_x_size), NULL));
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), scrolled(x_text(&A.x_obj_attrs), 220));

    gtk_box_append(GTK_BOX(page), heading("Change"));
    gtk_box_append(GTK_BOX(page), text_box(&A.x_edit_view, 5,
        "The attributes to set, to copy with, or to create from. Values as the attribute "
        "pane shows them; hex:... for bytes, file:/path for a file's contents."));
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("C_SetAttributeValue\xe2\x80\xa6",
                                           G_CALLBACK(on_x_change), GINT_TO_POINTER(J_X_SET_ATTR)));
    gtk_box_append(GTK_BOX(row), button_to("C_CopyObject\xe2\x80\xa6",
                                           G_CALLBACK(on_x_change), GINT_TO_POINTER(J_X_COPY)));
    gtk_box_append(GTK_BOX(row), button_to("C_CreateObject\xe2\x80\xa6",
                                           G_CALLBACK(on_x_change), GINT_TO_POINTER(J_X_CREATE)));
    GtkWidget *del = button_to("C_DestroyObject\xe2\x80\xa6", G_CALLBACK(on_x_change),
                               GINT_TO_POINTER(J_X_DESTROY));
    gtk_widget_set_margin_start(del, 18);
    gtk_box_append(GTK_BOX(row), del);
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), note_label(
        "Set and copy act on the object selected above; create needs no selection. Each "
        "asks once. Values typed here never reach the call log, which names attribute "
        "types only."));
    return scrolled_page(page);
}

/* Expert mode, stage 3: operations. One labelled row per XR_* bit. */
static void x_op_row(GtkWidget *grid, int r, const char *label, GtkWidget *w, int top) {
    GtkWidget *l = gtk_label_new(label);
    gtk_label_set_xalign(GTK_LABEL(l), 1.0f);
    if (top) { gtk_widget_set_valign(l, GTK_ALIGN_START); gtk_widget_set_margin_top(l, 6); }
    gtk_grid_attach(GTK_GRID(grid), l, 0, r, 1, 1);
    gtk_widget_set_hexpand(w, TRUE);
    gtk_grid_attach(GTK_GRID(grid), w, 1, r, 1, 1);
    A.x_op_lbl[r] = l;
    A.x_op_fld[r] = w;
}

/* A handle field, and a button that takes the Objects tab's selection. */
static GtkWidget *x_key_field(GtkWidget **entry) {
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    *entry = entry_with("an object handle, as the Objects tab lists it");
    gtk_widget_set_hexpand(*entry, TRUE);
    gtk_box_append(GTK_BOX(row), *entry);
    gtk_box_append(GTK_BOX(row), button_to("Use the selected object", G_CALLBACK(on_x_use_selected), *entry));
    return row;
}

static GtkWidget *x_ops_tab(void) {
    GtkWidget *page = op_page();
    A.x_op_box = page;
    A.x_op_session = note_label("No session: select one in the Sessions tab.");
    gtk_box_append(GTK_BOX(page), A.x_op_session);

    GtkWidget *top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    const char *names[XO_COUNT + 1];
    for (int i = 0; i < XO_COUNT; i++) names[i] = XOPS[i].menu;
    names[XO_COUNT] = NULL;
    A.x_op_drop = gtk_drop_down_new_from_strings(names);
    g_signal_connect(A.x_op_drop, "notify::selected", G_CALLBACK(on_x_op_changed), NULL);
    gtk_box_append(GTK_BOX(top), A.x_op_drop);
    gtk_box_append(GTK_BOX(top), button_to("Run", G_CALLBACK(on_x_run), NULL));
    gtk_box_append(GTK_BOX(page), top);

    GtkWidget *g = form();
    A.x_op_mech = entry_with("CKM_AES_GCM");
    g_signal_connect(A.x_op_mech, "changed", G_CALLBACK(on_x_mech_changed), NULL);
    x_op_row(g, 0, "Mechanism", A.x_op_mech, 0);
    GtkWidget *pbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    A.x_op_help = note_label("");
    gtk_box_append(GTK_BOX(pbox), A.x_op_help);
    gtk_box_append(GTK_BOX(pbox), text_box(&A.x_op_params, 3,
        "One field per line, name = value: iv = 000102..., aad = \"header\", tag_bits = 96, "
        "hash = CKM_SHA384, public = hex:04..., context = \"ctx\". raw = ... sends bytes as "
        "the whole parameter."));
    x_op_row(g, 1, "Parameter", pbox, 1);
    x_op_row(g, 2, "Key", x_key_field(&A.x_op_key), 0);
    x_op_row(g, 3, "Key to wrap", x_key_field(&A.x_op_key2), 0);
    x_op_row(g, 4, "Data", text_box(&A.x_op_data, 3,
        "Bytes: hex digits (spaces and colons allowed), hex:..., \"text\", or file:/path "
        "(at most 1 MiB)."), 1);
    x_op_row(g, 5, "Signature", text_box(&A.x_op_sig, 2,
        "The signature, as bytes: hex, hex:..., or file:/path."), 1);
    x_op_row(g, 6, "Template", text_box(&A.x_op_tmpl, 4,
        "One attribute per line, as in the Objects tab: CKA_CLASS = CKO_SECRET_KEY, "
        "CKA_VALUE_LEN = 32, CKA_TOKEN = false..."), 1);
    x_op_row(g, 7, "Private key template", text_box(&A.x_op_tmpl2, 3,
        "The private key's attributes: CKA_SIGN = true, CKA_SENSITIVE = true..."), 1);
    A.x_op_chunk = gtk_spin_button_new_with_range(0, 1048576, 1);
    gtk_widget_set_tooltip_text(A.x_op_chunk,
        "0: the single-part call, C_Encrypt. More: C_EncryptUpdate with parts of that many "
        "bytes, then C_EncryptFinal -- the same for digest, decrypt, sign and verify.");
    x_op_row(g, 8, "Part size", A.x_op_chunk, 0);
    A.x_op_rand = gtk_spin_button_new_with_range(1, 1048576, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(A.x_op_rand), 32);
    x_op_row(g, 9, "Length", A.x_op_rand, 0);
    gtk_box_append(GTK_BOX(page), g);

    gtk_box_append(GTK_BOX(page), heading("What the module answered"));
    gtk_box_append(GTK_BOX(page), scrolled(x_text(&A.x_op_result), 200));
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Save output\xe2\x80\xa6", G_CALLBACK(on_x_op_save), NULL));
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), note_label(
        "The output is shown in hex, a decryption's included: expert mode shows what the "
        "module gives. The call log gives byte counts, never the bytes. Operations that make "
        "an object ask once."));
    on_x_op_changed(NULL, NULL, NULL);
    on_x_mech_changed(GTK_EDITABLE(A.x_op_mech), NULL);
    return scrolled_page(page);
}

/* Expert mode, stage 4: import and export. */
static GtkWidget *x_io_tab(void) {
    GtkWidget *page = op_page();
    A.x_io_box = page;
    A.x_io_session = note_label("No session: select one in the Sessions tab.");
    gtk_box_append(GTK_BOX(page), A.x_io_session);

    gtk_box_append(GTK_BOX(page), heading("Import"));
    GtkWidget *g = form();
    const char *const kinds[] = { "A PKCS#12 file: a key pair and its certificate",
                                  "A certificate, DER or PEM", "A public key, DER or PEM", NULL };
    A.x_io_kind = gtk_drop_down_new_from_strings(kinds);
    g_signal_connect(A.x_io_kind, "notify::selected", G_CALLBACK(on_x_io_kind), NULL);
    form_row(g, 0, "What", A.x_io_kind);
    A.x_io_file = file_button("The file to import", &A.x_io_path);
    form_row(g, 1, "File", A.x_io_file);
    A.x_io_pass = gtk_password_entry_new();
    gtk_password_entry_set_show_peek_icon(GTK_PASSWORD_ENTRY(A.x_io_pass), TRUE);
    gtk_widget_set_hexpand(A.x_io_pass, TRUE);
    A.x_io_pass_lbl = gtk_label_new("Password");
    gtk_label_set_xalign(GTK_LABEL(A.x_io_pass_lbl), 1.0f);
    gtk_grid_attach(GTK_GRID(g), A.x_io_pass_lbl, 0, 2, 1, 1);
    gtk_grid_attach(GTK_GRID(g), A.x_io_pass, 1, 2, 1, 1);
    A.x_io_label = entry_with("CKA_LABEL, the same on every object imported");
    form_row(g, 3, "Label", A.x_io_label);
    A.x_io_id = entry_with("CKA_ID in hex; empty: the SHA-1 of the public key");
    form_row(g, 4, "ID", A.x_io_id);
    GtkWidget *checks = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    A.x_io_token = gtk_check_button_new_with_label("On the token");
    gtk_check_button_set_active(GTK_CHECK_BUTTON(A.x_io_token), TRUE);
    gtk_widget_set_tooltip_text(A.x_io_token, "CKA_TOKEN. Unticked: the objects last as long as the session.");
    A.x_io_sens = gtk_check_button_new_with_label("Sensitive");
    gtk_check_button_set_active(GTK_CHECK_BUTTON(A.x_io_sens), TRUE);
    gtk_widget_set_tooltip_text(A.x_io_sens, "The private key's CKA_SENSITIVE: its values cannot be read back.");
    A.x_io_extr = gtk_check_button_new_with_label("Extractable");
    gtk_widget_set_tooltip_text(A.x_io_extr, "The private key's CKA_EXTRACTABLE: it can be wrapped.");
    gtk_box_append(GTK_BOX(checks), A.x_io_token);
    gtk_box_append(GTK_BOX(checks), A.x_io_sens);
    gtk_box_append(GTK_BOX(checks), A.x_io_extr);
    form_row(g, 5, "", checks);
    gtk_box_append(GTK_BOX(page), g);
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Import", G_CALLBACK(on_x_import), NULL));
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), note_label(
        "Keys go in as the standard writes them: RSA by its components, EC by its curve and "
        "scalar, Ed25519, Ed448 and ML-DSA by their bytes. All the objects or none: when the "
        "module refuses one, those made before it are destroyed again. The password and the "
        "key never reach the call log."));

    gtk_box_append(GTK_BOX(page), heading("Export"));
    GtkWidget *g2 = form();
    form_row(g2, 0, "Object", x_key_field(&A.x_io_obj));
    A.x_io_pem = gtk_check_button_new_with_label("Write PEM (otherwise DER)");
    gtk_check_button_set_active(GTK_CHECK_BUTTON(A.x_io_pem), TRUE);
    form_row(g2, 1, "", A.x_io_pem);
    gtk_box_append(GTK_BOX(page), g2);
    GtkWidget *row2 = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row2), button_to("Export\xe2\x80\xa6", G_CALLBACK(on_x_export), NULL));
    gtk_box_append(GTK_BOX(page), row2);
    gtk_box_append(GTK_BOX(page), note_label(
        "A certificate, as its CKA_VALUE; a public key, as a SubjectPublicKeyInfo built from "
        "its attributes. A private or a secret key leaves a module wrapped: the Operations "
        "tab's Wrap a key."));

    gtk_box_append(GTK_BOX(page), heading("What the module answered"));
    gtk_box_append(GTK_BOX(page), scrolled(x_text(&A.x_io_result), 120));
    on_x_io_kind(NULL, NULL, NULL);
    return scrolled_page(page);
}

/* Stage 5, operator mode: the CA every other step works for. */
static GtkWidget *op_ca_tab(void) {
    GtkWidget *page = op_page();
    gtk_box_append(GTK_BOX(page), heading("This CA"));
    GtkWidget *g = form();
    A.op_key_drop = gtk_drop_down_new(G_LIST_MODEL(g_object_ref(A.key_labels)), NULL);
    form_row(g, 0, "CA key", A.op_key_drop);
    A.op_ca_btn = file_button("The CA's certificate", &A.op_ca_path);
    form_row(g, 1, "CA certificate", A.op_ca_btn);
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    A.op_db_btn = button_to("Open\xe2\x80\xa6", G_CALLBACK(on_op_db_open), NULL);
    gtk_widget_set_hexpand(A.op_db_btn, TRUE);
    gtk_box_append(GTK_BOX(row), A.op_db_btn);
    gtk_box_append(GTK_BOX(row), button_to("New\xe2\x80\xa6", G_CALLBACK(on_op_db_new), NULL));
    form_row(g, 2, "Database", row);
    A.op_crl_btn = button_to("Choose\xe2\x80\xa6", G_CALLBACK(on_op_crl_choose), NULL);
    gtk_widget_set_tooltip_text(A.op_crl_btn,
        "The file a web server serves at the CRL URLs. Publishing replaces it.");
    form_row(g, 3, "Published CRL", A.op_crl_btn);
    GtkWidget *urls = text_box(&A.op_urls_view, 3,
        "Where that file is served, one URL per line, at most 8. Every certificate "
        "this CA issues carries them. http://... or ldap://...?attribute.");
    form_row_top(g, 4, "CRL URLs", urls);
    gtk_box_append(GTK_BOX(page), g);
    A.op_crl_status = note_label("No CRL location chosen.");
    gtk_widget_remove_css_class(A.op_crl_status, "dim-label");
    gtk_box_append(GTK_BOX(page), A.op_crl_status);

    A.op_ca_signing_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_box_append(GTK_BOX(A.op_ca_signing_box), heading("Create a new CA"));
    g = form();
    A.op_new_label = entry_with("label for the CA's key; one not already on the token");
    form_row(g, 0, "Key label", A.op_new_label);
    A.op_new_subject = entry_with("/C=FR/O=Simorgh Labs/CN=Example Root CA");
    form_row(g, 1, "Subject", A.op_new_subject);
    A.op_new_days = gtk_spin_button_new_with_range(1, 36500, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(A.op_new_days), 3650);
    form_row(g, 2, "Days", A.op_new_days);
    A.op_new_alg = alg_drop();
    form_row(g, 3, "Algorithm", A.op_new_alg);
    gtk_box_append(GTK_BOX(A.op_ca_signing_box), g);
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Create CA\xe2\x80\xa6", G_CALLBACK(on_op_new_ca), NULL));
    gtk_box_append(GTK_BOX(A.op_ca_signing_box), row);
    gtk_box_append(GTK_BOX(A.op_ca_signing_box), note_label(
        "Generates the key pair and the self-signed root, and makes them this CA. "
        "Then: a database, where the CRL is published, its URLs, and the first CRL "
        "from the Revoke tab -- issuing is refused until one exists."));
    gtk_box_append(GTK_BOX(page), A.op_ca_signing_box);
    return scrolled_page(page);
}

static GtkWidget *op_issue_tab(void) {
    GtkWidget *page = op_page();
    A.op_issue_banner = note_label("No CRL location chosen.");
    gtk_widget_remove_css_class(A.op_issue_banner, "dim-label");
    gtk_box_append(GTK_BOX(page), A.op_issue_banner);
    GtkWidget *g = form();
    A.op_csr_btn = file_button("The request to sign", &A.op_csr_path);
    form_row(g, 0, "Request", A.op_csr_btn);
    A.op_subject = entry_with("as requested");
    form_row(g, 1, "Subject", A.op_subject);
    A.op_san = entry_with("DNS:example.org,IP:192.0.2.1");
    form_row(g, 2, "SAN", A.op_san);
    const char *const profiles[] = { "end-entity", "ocsp-responder (delegated)", NULL };
    A.op_profile = gtk_drop_down_new_from_strings(profiles);
    form_row(g, 3, "Profile", A.op_profile);
    A.op_days = gtk_spin_button_new_with_range(1, 36500, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(A.op_days), 365);
    form_row(g, 4, "Days", A.op_days);
    g_signal_connect(A.op_profile, "notify::selected", G_CALLBACK(on_profile_changed), A.op_days);
    gtk_box_append(GTK_BOX(page), g);
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Issue\xe2\x80\xa6", G_CALLBACK(on_op_issue), NULL));
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), note_label(
        "Signed by the CA set on the CA tab, with its CRL URLs. Refused when there are "
        "no CRL URLs, or when the published CRL is missing or expired. The request's "
        "proof of possession is checked before anything is signed."));
    return scrolled_page(page);
}

static GtkWidget *op_revoke_tab(void) {
    GtkWidget *page = op_page();
    GtkWidget *g = form();
    A.op_serial = entry_with("serial in hex, as the certificate carries it");
    form_row(g, 0, "Serial", serial_row(A.op_serial));
    A.op_reason = gtk_drop_down_new_from_strings(reasons);
    form_row(g, 1, "Reason", A.op_reason);
    A.op_crl_days = gtk_spin_button_new_with_range(1, 3650, 1);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(A.op_crl_days), 30);
    form_row(g, 2, "CRL days", A.op_crl_days);
    gtk_box_append(GTK_BOX(page), g);
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Revoke and publish\xe2\x80\xa6", G_CALLBACK(on_op_revoke), NULL));
    gtk_box_append(GTK_BOX(row), button_to("Publish CRL now", G_CALLBACK(on_op_publish), NULL));
    gtk_box_append(GTK_BOX(page), row);
    gtk_box_append(GTK_BOX(page), note_label(
        "A revocation is published as soon as it is recorded. Publish again before "
        "the current list expires -- the CA tab says when -- or every certificate "
        "of this CA stops being checkable."));
    return scrolled_page(page);
}

static void activate(GtkApplication *app, gpointer ud) {
    (void)ud;
    A.win = gtk_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(A.win), "fhsm-gui \xe2\x80\x94 exploration");
    gtk_window_set_default_size(GTK_WINDOW(A.win), 1100, 680);
    g_signal_connect(A.win, "close-request", G_CALLBACK(on_close), NULL);

    GtkWidget *outer = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_start(outer, 10);
    gtk_widget_set_margin_end(outer, 10);
    gtk_widget_set_margin_top(outer, 10);
    gtk_widget_set_margin_bottom(outer, 10);
    gtk_window_set_child(GTK_WINDOW(A.win), outer);

    /* The module. */
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), gtk_label_new("PKCS#11 module"));
    A.module_entry = gtk_entry_new();
    gtk_editable_set_text(GTK_EDITABLE(A.module_entry), "./libfreehsm.so");
    gtk_widget_set_hexpand(A.module_entry, TRUE);
    gtk_box_append(GTK_BOX(row), A.module_entry);
    A.load_btn = gtk_button_new_with_label("Load");
    g_signal_connect(A.load_btn, "clicked", G_CALLBACK(on_load), NULL);
    gtk_box_append(GTK_BOX(row), A.load_btn);
    A.unload_btn = gtk_button_new_with_label("Unload");
    gtk_widget_set_tooltip_text(A.unload_btn,
        "Closes the session, finalises the module and forgets it, so that another can be loaded.");
    g_signal_connect(A.unload_btn, "clicked", G_CALLBACK(on_unload), NULL);
    gtk_box_append(GTK_BOX(row), A.unload_btn);
    GtkWidget *mode_label = gtk_label_new("Mode");
    gtk_widget_set_margin_start(mode_label, 12);
    gtk_box_append(GTK_BOX(row), mode_label);
    const char *const modes[] = { "Exploration", "Operator", "Expert", NULL };
    GtkWidget *mode_switch = gtk_drop_down_new_from_strings(modes);
    gtk_widget_set_valign(mode_switch, GTK_ALIGN_CENTER);
    gtk_widget_set_tooltip_text(mode_switch,
        "Exploration: every operation, with the command line's defaults. "
        "Operator: guided steps for one CA, and refusals where the command line "
        "trusts its user. Expert: the module's own calls and answers, one by one.");
    gtk_box_append(GTK_BOX(row), mode_switch);
    gtk_box_append(GTK_BOX(outer), row);

    GtkWidget *paned = gtk_paned_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_widget_set_vexpand(paned, TRUE);
    gtk_box_append(GTK_BOX(outer), paned);

    /* Left: slots, login, keys. */
    GtkWidget *left = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_end(left, 8);

    gtk_box_append(GTK_BOX(left), heading("Slots"));
    A.slots_box = gtk_list_box_new();
    g_signal_connect(A.slots_box, "row-selected", G_CALLBACK(on_slot_selected), NULL);
    gtk_box_append(GTK_BOX(left), scrolled(A.slots_box, 110));

    /* Initialising a token: folded away, as it is done once per token. */
    GtkWidget *init = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    GtkWidget *ig = form();
    A.init_label = entry_with("freehsm");
    form_row(ig, 0, "Token label", A.init_label);
    A.init_so = gtk_password_entry_new();
    form_row(ig, 1, "SO PIN", A.init_so);
    A.init_so2 = gtk_password_entry_new();
    form_row(ig, 2, "SO PIN again", A.init_so2);
    A.init_user = gtk_password_entry_new();
    form_row(ig, 3, "User PIN", A.init_user);
    A.init_user2 = gtk_password_entry_new();
    form_row(ig, 4, "User PIN again", A.init_user2);
    gtk_box_append(GTK_BOX(init), ig);
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_append(GTK_BOX(row), button_to("Initialise\xe2\x80\xa6", G_CALLBACK(on_init), NULL));
    gtk_box_append(GTK_BOX(init), row);
    gtk_box_append(GTK_BOX(init), note_label(
        "For the slot chosen above. The Security Officer PIN can re-initialise the "
        "token and reset the user PIN; the user PIN is the one applications log in "
        "with. Re-initialising a token destroys every key on it."));
    A.init_box = gtk_expander_new("Initialise a token");
    gtk_expander_set_child(GTK_EXPANDER(A.init_box), init);
    gtk_box_append(GTK_BOX(left), A.init_box);

    gtk_box_append(GTK_BOX(left), heading("Log in"));
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    A.pin_entry = gtk_password_entry_new();
    gtk_widget_set_hexpand(A.pin_entry, TRUE);
    g_signal_connect(A.pin_entry, "activate", G_CALLBACK(on_login), NULL);
    gtk_box_append(GTK_BOX(row), A.pin_entry);
    A.login_btn = gtk_button_new_with_label("Log in");
    g_signal_connect(A.login_btn, "clicked", G_CALLBACK(on_login), NULL);
    gtk_box_append(GTK_BOX(row), A.login_btn);
    A.logout_btn = gtk_button_new_with_label("Log out");
    gtk_widget_set_tooltip_text(A.logout_btn,
        "Closes the session; the module logs the token out when its last session closes.");
    g_signal_connect(A.logout_btn, "clicked", G_CALLBACK(on_logout), NULL);
    gtk_box_append(GTK_BOX(row), A.logout_btn);
    gtk_box_append(GTK_BOX(left), row);

    gtk_box_append(GTK_BOX(left), heading("Keys and certificates"));
    A.keys_box = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(A.keys_box), GTK_SELECTION_SINGLE);
    g_signal_connect(A.keys_box, "row-selected", G_CALLBACK(on_object_selected), NULL);
    gtk_box_append(GTK_BOX(left), scrolled(A.keys_box, 160));
    /* Generating and deleting, on one row right under the list they change.
     * Generation sat below the attribute pane, and with two panes that grow
     * it was pushed out of the window on an ordinary screen (2026-10-10). */
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    A.label_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(A.label_entry), "label for a new key");
    gtk_widget_set_hexpand(A.label_entry, TRUE);
    g_signal_connect(A.label_entry, "activate", G_CALLBACK(on_keygen), NULL);
    gtk_box_append(GTK_BOX(row), A.label_entry);
    A.keygen_alg = keygen_drop();
    gtk_box_append(GTK_BOX(row), A.keygen_alg);
    A.keygen_btn = gtk_button_new_with_label("Generate key");
    g_signal_connect(A.keygen_btn, "clicked", G_CALLBACK(on_keygen), NULL);
    gtk_box_append(GTK_BOX(row), A.keygen_btn);
    A.delete_btn = gtk_button_new_with_label("Delete\xe2\x80\xa6");
    gtk_widget_set_tooltip_text(A.delete_btn,
        "Delete the selected object, and any others sharing its label that you tick. "
        "Nothing deleted from a token comes back.");
    g_signal_connect(A.delete_btn, "clicked", G_CALLBACK(on_delete), NULL);
    gtk_widget_set_margin_start(A.delete_btn, 18);
    gtk_box_append(GTK_BOX(row), A.delete_btn);
    gtk_box_append(GTK_BOX(left), row);
    gtk_box_append(GTK_BOX(left), heading("Attributes of the selected object"));
    A.attr_view = gtk_label_new("");
    gtk_label_set_selectable(GTK_LABEL(A.attr_view), TRUE);
    gtk_label_set_xalign(GTK_LABEL(A.attr_view), 0.0f);
    gtk_label_set_yalign(GTK_LABEL(A.attr_view), 0.0f);
    gtk_widget_add_css_class(A.attr_view, "monospace");
    gtk_widget_set_margin_start(A.attr_view, 6);
    gtk_box_append(GTK_BOX(left), scrolled(A.attr_view, 140));

    A.x_slot_names = gtk_string_list_new(NULL);
    GtkWidget *tabs = gtk_notebook_new();
    /* Up to eleven tabs in expert mode: side by side they were wider than the
     * pane, which was then as wide as all of them or cut. Scrollable, the row
     * of tabs takes the pane's width and arrows reach the rest. */
    gtk_notebook_set_scrollable(GTK_NOTEBOOK(tabs), TRUE);
    /* Scrolled, as the other tabs are, so a low screen scrolls rather than
     * cuts the tab off. */
    GtkWidget *token_page = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(token_page), left);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(token_page), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    A.page_x_module = x_module_tab();
    gtk_notebook_append_page(GTK_NOTEBOOK(tabs), A.page_x_module, gtk_label_new("Module"));
    A.page_x_sessions = x_sessions_tab();
    gtk_notebook_append_page(GTK_NOTEBOOK(tabs), A.page_x_sessions, gtk_label_new("Sessions"));
    A.page_x_objects = x_objects_tab();
    gtk_notebook_append_page(GTK_NOTEBOOK(tabs), A.page_x_objects, gtk_label_new("Objects"));
    A.page_x_ops = x_ops_tab();
    gtk_notebook_append_page(GTK_NOTEBOOK(tabs), A.page_x_ops, gtk_label_new("Operations"));
    A.page_x_io = x_io_tab();
    gtk_notebook_append_page(GTK_NOTEBOOK(tabs), A.page_x_io, gtk_label_new("Import / export"));
    gtk_notebook_append_page(GTK_NOTEBOOK(tabs), token_page, gtk_label_new("Token"));
    A.page_certs = cert_tab();       /* first: it creates the key list the others share */
    gtk_notebook_append_page(GTK_NOTEBOOK(tabs), A.page_certs, gtk_label_new("Certificates"));
    A.page_revocation = revocation_tab();
    gtk_notebook_append_page(GTK_NOTEBOOK(tabs), A.page_revocation, gtk_label_new("Revocation"));
    A.page_op_ca = op_ca_tab();
    gtk_notebook_append_page(GTK_NOTEBOOK(tabs), A.page_op_ca, gtk_label_new("CA"));
    A.page_op_issue = op_issue_tab();
    gtk_notebook_append_page(GTK_NOTEBOOK(tabs), A.page_op_issue, gtk_label_new("Issue"));
    A.page_op_revoke = op_revoke_tab();
    gtk_notebook_append_page(GTK_NOTEBOOK(tabs), A.page_op_revoke, gtk_label_new("Revoke"));
    gtk_notebook_append_page(GTK_NOTEBOOK(tabs), signing_tab(), gtk_label_new("Signing"));
    gtk_notebook_append_page(GTK_NOTEBOOK(tabs), encryption_tab(), gtk_label_new("Encryption"));
    /* Exploration first; the selector swaps the middle tabs, or shows
     * expert mode's two in front. */
    gtk_widget_set_visible(A.page_op_ca, FALSE);
    gtk_widget_set_visible(A.page_op_issue, FALSE);
    gtk_widget_set_visible(A.page_op_revoke, FALSE);
    gtk_widget_set_visible(A.page_x_module, FALSE);
    gtk_widget_set_visible(A.page_x_sessions, FALSE);
    gtk_widget_set_visible(A.page_x_objects, FALSE);
    gtk_widget_set_visible(A.page_x_ops, FALSE);
    gtk_widget_set_visible(A.page_x_io, FALSE);
    g_signal_connect(mode_switch, "notify::selected", G_CALLBACK(on_mode), NULL);
    gtk_paned_set_start_child(GTK_PANED(paned), tabs);

    /* Right: the call log. */
    GtkWidget *right = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_margin_start(right, 8);
    row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *h = heading("PKCS#11 calls");
    gtk_widget_set_hexpand(h, TRUE);
    gtk_box_append(GTK_BOX(row), h);
    GtkWidget *clear = gtk_button_new_with_label("Clear");
    g_signal_connect(clear, "clicked", G_CALLBACK(on_clear_log), NULL);
    gtk_box_append(GTK_BOX(row), clear);
    gtk_box_append(GTK_BOX(right), row);
    A.log_view = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(A.log_view), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(A.log_view), TRUE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(A.log_view), GTK_WRAP_WORD_CHAR);
    gtk_box_append(GTK_BOX(right), scrolled(A.log_view, 300));
    GtkWidget *note = gtk_label_new("PINs and attribute values are never shown here.");
    gtk_label_set_xalign(GTK_LABEL(note), 0.0f);
    gtk_widget_add_css_class(note, "dim-label");
    gtk_box_append(GTK_BOX(right), note);
    gtk_paned_set_end_child(GTK_PANED(paned), right);
    gtk_paned_set_position(GTK_PANED(paned), 540);
    /* Never narrower than the tabs ask: a pane shrunk below its minimum is
     * shown by its right-hand side, its left -- where the labels are -- cut
     * off. The tabs scroll sideways instead (GTK_POLICY_AUTOMATIC above), so
     * what they ask is small. */
    gtk_paned_set_shrink_start_child(GTK_PANED(paned), FALSE);

    /* Status. */
    A.status = gtk_label_new("Load a PKCS#11 module to begin.");
    gtk_label_set_xalign(GTK_LABEL(A.status), 0.0f);
    gtk_label_set_wrap(GTK_LABEL(A.status), TRUE);
    gtk_label_set_selectable(GTK_LABEL(A.status), TRUE);
    gtk_box_append(GTK_BOX(outer), A.status);

    /* The log is on before the module is loaded, so C_Initialize shows. */
    pkiops_set_call_log(on_call, NULL);
    /* The published CRL's state is re-read once a minute: an expiry nobody
     * looks at is the one this mode exists to catch. */
    g_timeout_add_seconds(60, on_crl_tick, NULL);
    update_sensitivity();
    gtk_window_present(GTK_WINDOW(A.win));
}

/* app.quit: Ctrl+Q, and how tests/gui_smoke.sh ends the program from outside
 * (`gapplication action com.chaharsou.FhsmGui quit`). It closes the window
 * the way its close button does, so it goes through on_close: refused while
 * a call is running, and the session and module closed otherwise. */
static void on_quit(GSimpleAction *a, GVariant *p, gpointer app) {
    (void)a; (void)p;
    if (A.win) gtk_window_close(GTK_WINDOW(A.win));
    else       g_application_quit(G_APPLICATION(app));   /* asked before the window exists */
}

int main(int argc, char **argv) {
    GtkApplication *app = gtk_application_new("com.chaharsou.FhsmGui",
                                              G_APPLICATION_DEFAULT_FLAGS);
    static const GActionEntry actions[] = {
        { .name = "quit", .activate = on_quit },
    };
    g_action_map_add_action_entries(G_ACTION_MAP(app), actions,
                                    G_N_ELEMENTS(actions), app);
    const char *const quit_accels[] = { "<Control>q", NULL };
    gtk_application_set_accels_for_action(app, "app.quit", quit_accels);
    g_signal_connect(app, "activate", G_CALLBACK(activate), NULL);
    int rc = g_application_run(G_APPLICATION(app), argc, argv);
    g_object_unref(app);
    return rc;
}
