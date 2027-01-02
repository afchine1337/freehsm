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
 * ========================================================================= */
/* ===========================================================================
 * fhsm_token.c --- Encrypted token store (slot persistence).
 *
 *  Layout : one binary file per slot (317-byte fixed header + optional
 *  AES-256-GCM objects section). The DEK is wrapped under PBKDF2 +
 *  AES-GCM keyed by the operator's PIN. Objects live in a second
 *  AES-GCM blob keyed by the DEK. Full byte-level specification :
 *  docs/TOKEN_STORE_FORMAT.md (#108).
 *
 *  Fixed layout = constant-time parse, no allocator on the hot path,
 *  minimal parser attack surface per CC EAL4+ ADV_TDS.3 ("the simpler
 *  the better").
 *
 *  PIN throttling and lockout : see header for the rules. Counters are
 *  stored plaintext in the header (they must be readable before login)
 *  so the throttle survives process restart.
 * ========================================================================= */

#include "fhsm_common.h"
#include "fhsm_token.h"
#include "fhsm_crypto.h"
#include "fhsm_audit.h"
#include "fhsm_token_tpm.h"
#include "fhsm_apilock.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/file.h>
#include <sys/stat.h>

/* ---------------------------------------------------------------------------
 * Opaque token struct. Lives outside the secure heap (the *file path*,
 * label, serial, and failure counters are non-sensitive). Only the
 * unwrapped DEK pointer is secure-heap-resident.
 * ----------------------------------------------------------------------- */
/* ---------------------------------------------------------------------------
 * Object store layout. PKCS#11 objects are stored inside the token as
 * fixed-record structs (no dynamic attribute table) so the per-object
 * memory footprint is bounded. The full attribute model is supported
 * by serializing extra attributes in the `extras` opaque blob (CBOR
 * in production) ; the integration test exercises only the scalar
 * fields below.
 * ----------------------------------------------------------------------- */
/* Per-token object capacity comes from fhsm_token.h, included above.
 *
 * There used to be a second #ifndef/#define 1024 right here. It could not
 * disagree with the header -- the header is included first, so the guard never
 * fired and this copy was dead -- which is a quieter failure than divergence,
 * not a safer one: editing the number here changed nothing at all, silently.
 * The fixed in-memory array trades RAM for simplicity (constant time, no
 * allocator on the object hot path); -DFHSM_MAX_OBJECTS=N still overrides it,
 * and FHSM_SECURE_HEAP_BYTES is checked against it by the _Static_assert
 * below rather than by hoping the two were updated together. */
#define FHSM_OBJ_LABEL_LEN  64
/* Value buffer sized to hold the largest supported key type :
 *   RSA-4096 PKCS#8 priv     ≈ 2400 bytes
 *   ML-DSA-87 PKCS#8 priv    ≈ 4896 bytes  (FIPS 204)
 *   ML-KEM-1024 PKCS#8 priv  ≈ 3168 bytes  (FIPS 203)
 *   SLH-DSA-* priv           ≤ 64 bytes
 * 5500 covers ML-DSA-87 with margin. Symmetric keys use only the
 * first 16-64 bytes ; the unused tail is zeroized.
 *
 * v2 (#110) : FHSM_OBJ_VALUE_LEN is frozen as the LEGACY v1 record
 * field size (still needed to parse v1 blobs). The in-memory buffer
 * and the v2 on-disk cap is FHSM_OBJ_VALUE_MAX, sized for X.509
 * certificates carrying PQC / composite keys and signatures
 * (ML-DSA-87 cert ~8-10 KB ; composite larger). */
#define FHSM_OBJ_VALUE_LEN  5500      /* legacy v1 record field size  */
/* #125 large-object storage : the in-memory value is now heap-allocated
 * (see fhsm_object_t.value), so this cap no longer costs static memory.
 * FHSM_OBJ_VALUE_MAX, the v2 per-object value cap, is in fhsm_token.h. */

/* The secure-heap arena must be able to hold a full token of sensitive values
 * (#127). That link is set by hand -- the 8 MiB default was computed for
 * FHSM_MAX_OBJECTS = 1024 -- so someone building with a larger count would
 * otherwise get an arena too small for it and a run of unexplained
 * CKR_DEVICE_MEMORY. Forgetting exactly this kind of
 * derived bound is what broke loading past 11 objects in v1.4.0.
 *
 * 5 120 bytes per object is the working assumption: an ML-DSA-87 private key,
 * the largest sensitive value the module generates, measures 4 962 bytes.
 * Public keys and certificates are not sensitive and never enter the arena.
 * The assert deliberately does not compute the arena size from the object
 * count -- it refuses an inconsistent pair rather than guess a good one. */
#define FHSM_SENSITIVE_VALUE_TYPICAL  5120u
_Static_assert(FHSM_SECURE_HEAP_BYTES
                 >= (size_t)FHSM_MAX_OBJECTS * FHSM_SENSITIVE_VALUE_TYPICAL,
               "FHSM_SECURE_HEAP_BYTES too small for FHSM_MAX_OBJECTS: a full "
               "token of sensitive values will not fit in the mlock'd arena. "
               "Raise FHSM_SECURE_HEAP_BYTES (include/fhsm_common.h) or lower "
               "FHSM_MAX_OBJECTS.");

/* FHSM_POLICY_MECH_MAX, _ATTR_MAX and _VALUE_MAX are in fhsm_token.h: a caller
 * that builds a policy has to know what the store will accept before it calls,
 * and a cap it can only discover by being refused is a cap it will hit in
 * production. The on-disk entry size stays here -- that one is nobody's
 * business above this file. The v4 record comment below says where the numbers
 * came from. */
#define FHSM_POLICY_ENTRY_SZ     56u   /* 8 header + 48 value, on disk */

/* fhsm_policy_attr_t and the FHSM_POLICY_KIND_* values are in fhsm_token.h:
 * the PKCS#11 layer builds these entries from the caller's CK_ATTRIBUTE array
 * and hands them over, so the shape is part of the interface, not of this
 * file. */

#define FHSM_PENDING_GONE_MAX 64
#define FHSM_OBJ_TAG_LEN  6

typedef struct fhsm_object_s {
    uint32_t handle;        /* CK_OBJECT_HANDLE, opaque to PKCS#11 caller */
    uint32_t sid;           /* a token object's number in the file, the same
                             * for every process; 0 for a session object */
    uint32_t class;         /* CKO_SECRET_KEY, CKO_DATA, ... */
    uint32_t key_type;      /* CKK_AES, CKK_GENERIC_SECRET, ... */
    uint32_t value_len;     /* actual key bytes used */
    uint8_t  label[FHSM_OBJ_LABEL_LEN];
    uint8_t *value;         /* heap-allocated, value_len bytes (#125) */
    uint8_t  id[32];        /* CKA_ID */
    uint32_t id_len;
    uint8_t  flags;         /* bit 0 = CKA_PRIVATE, bit 1 = CKA_EXTRACTABLE */
    /* Second flags byte (FHSM_OBJF2_*), serialised into the v3 record's pad
     * byte at offset 203. Negative sense: set = restricted, so zero -- which
     * is what every record written before 2026-09-19 carries there -- means
     * permitted, and no migration is needed. */
    uint8_t  flags2;
    /* Third flags byte (FHSM_OBJF3_*), serialised into the v4 record's spare
     * byte at offset 118. Same polarity rule as flags2: zero is what every
     * record written before it carried there, and zero means what those
     * records meant. */
    uint8_t  flags3;
    /* In-memory only (NOT serialised to the .tok file) : 0 = persistent
     * token object ; non-zero = session object owned by that session
     * handle, destroyed on C_CloseSession and never written to disk
     * (#125 PKCS#11 CKA_TOKEN semantics). */
    uint32_t owner_session;
    /* Per-object usage flags (CKA_ENCRYPT/DECRYPT/SIGN/VERIFY/WRAP/UNWRAP/
     * DERIVE), serialised in a previously-spare record byte. Bit 7
     * (0x80) = "explicit usage stored" ; if unset (legacy objects) the
     * PKCS#11 layer falls back to class defaults. #125. */
    uint8_t  usage_flags;
    /* CKA_START_DATE / CKA_END_DATE (CK_DATE, "YYYYMMDD") and CKA_APPLICATION,
     * persisted by the v3 record at offsets 120..202. Presence is tracked by
     * the *_len fields -- "absent" and "set to empty" are different answers to
     * a reader, and a length byte is what tells them apart. That is the same
     * problem the policy attributes below have, and they solve it the same
     * way, in flags2 rather than in a count. */
    uint8_t  start_date[8];
    uint8_t  start_date_len;
    uint8_t  end_date[8];
    uint8_t  end_date_len;
    uint8_t  application[FHSM_OBJ_LABEL_LEN];
    uint8_t  application_len;
    /* Which allocator owns `value` (#127). In-memory only. Needed because the
     * choice is made from the SENSITIVE flag at allocation time, and that flag
     * can later turn on -- freeing with the wrong allocator would corrupt one
     * of the two heaps. */
    uint8_t  value_secure;
    /* Per-object policy, persisted by the v4 record.
     *
     * A count of zero cannot mean two things at once. "No CKA_ALLOWED_MECHANISMS
     * was ever set" permits every mechanism; "CKA_ALLOWED_MECHANISMS was set to
     * the empty list" permits none, and pkcs11-check sends exactly that case.
     * The store already had to answer this for CKA_START_DATE and answered it
     * with an explicit length byte; a count byte cannot, because both readings
     * are zero.
     *
     * So presence lives in flags2, whose bits are negative -- set = restricted.
     * Present means a restriction exists, absent means none, and a record
     * written before these bits meant anything reads as unrestricted. Same
     * polarity argument as FHSM_OBJF2_NO_ENCAPSULATE, for the same reason. */
    uint8_t  allowed_count;
    uint32_t allowed[FHSM_POLICY_MECH_MAX];
    uint8_t  wrap_count;
    fhsm_policy_attr_t wrap[FHSM_POLICY_ATTR_MAX];
    uint8_t  unwrap_count;
    fhsm_policy_attr_t unwrap[FHSM_POLICY_ATTR_MAX];
    uint8_t  derive_count;
    fhsm_policy_attr_t derive[FHSM_POLICY_ATTR_MAX];
    /* Persisted by the v5 record. keygen_set tells a recorded mechanism from
     * none: zero is CKM_RSA_PKCS_KEY_PAIR_GEN. An object_id_len of zero is
     * the attribute's default, empty. */
    uint32_t keygen_mech;
    uint8_t  keygen_set;
    uint8_t  object_id_len;
    uint8_t  object_id[FHSM_OBJ_OBJECT_ID_MAX];
    /* A certificate's CKA_HASH_OF_SUBJECT_PUBLIC_KEY and
     * CKA_HASH_OF_ISSUER_PUBLIC_KEY, also in the v5 record. Empty by default,
     * as CKA_OBJECT_ID is, so a length is all that presence needs. */
    uint8_t  hash_subj_len;
    uint8_t  hash_subj[FHSM_OBJ_CERT_HASH_MAX];
    uint8_t  hash_iss_len;
    uint8_t  hash_iss[FHSM_OBJ_CERT_HASH_MAX];
    /* The object's name across processes: random, given when it is made and
     * never changed, written in the v5 record's pad after the two hash
     * lengths. Handles cannot serve: two processes give the same one to
     * different objects. First for the pending objects only (#45), for every
     * object since CKA_UNIQUE_ID is made from it
     * (fhsm_token_object_get_unique_id). All zero for a token object written
     * by an older build, which has none and is not given one. */
    uint8_t  obj_tag[FHSM_OBJ_TAG_LEN];
    /* In-memory only: the key's next IV counter value, see
     * fhsm_token_object_next_iv_counter. */
    uint64_t iv_counter;
    uint8_t  seen;          /* reconcile()'s own mark */
} fhsm_object_t;


struct fhsm_token_s {
    pthread_mutex_t mu;

    char     path[512];
    char     label[64];
    char     serial[64];
    uint8_t  salt_so[16];
    uint8_t  salt_user[16];
    uint32_t pbkdf2_iter;
    uint8_t  so_wrap_nonce[12];
    uint8_t  so_wrap_ct[48];    /* 32 (DEK) + 16 (GCM tag) */
    uint8_t  user_wrap_nonce[12];
    uint8_t  user_wrap_ct[48];
    int      user_initialized;

    uint32_t failed_so;
    uint32_t failed_user;
    uint64_t throttle_so_until_ms;
    uint64_t throttle_user_until_ms;

    /* Live --- DEK is in the secure heap and is zeroized on logout. */
    uint8_t *dek;       /* fhsm_secure_malloc, 32 bytes when logged-in */
    /* 1 while `dek` holds the token's key. The buffer outlives the key: a
     * logout and a wrong PIN zeroize it in place and leave it allocated, so
     * `dek != NULL` says nothing about its content. write_atomic() read it
     * that way, and a wrong PIN after a logout re-encrypted the object store
     * under 32 zero bytes; in a fresh process the same write dropped the
     * store (tests/test_wrong_pin_store.c). Everything that encrypts with the
     * DEK or changes the store asks this, not the pointer. */
    int      dek_live;
    fhsm_role_t logged_in;

    /* Object store. Populated by fhsm_token_objects_load after login.
     * `objects_dirty` flips to 1 when an object is added/destroyed and
     * the .tok file is rewritten on the next fhsm_token_objects_write. */
    fhsm_object_t  objects[FHSM_MAX_OBJECTS];
    uint32_t       object_count;
    uint32_t       next_handle;
    uint32_t       next_sid;         /* the next number to give in the file */
    uint32_t       ident_below;      /* see handle_for */
    int            objects_dirty;
    int            objects_loaded;   /* 1 after first successful load */
    /* 1 while objects[] holds only the public view, read in clear from the
     * public section at load time, before any login. Readable, never
     * written: every mutation asks objects_loaded, which stays 0 until the
     * encrypted store replaces this view at login. */
    int            objects_public;
    /* The pending objects (FHSM_OBJF3_PENDING) this process destroyed. A
     * write takes into memory the pending objects another process wrote to
     * the section (pending_adopt); without this list it would take back the
     * ones this process destroyed, which are in the section on disk until
     * that same write replaces it. A ring of the last FHSM_PENDING_GONE_MAX. */
    struct { uint8_t tag[FHSM_OBJ_TAG_LEN]; } pending_gone[FHSM_PENDING_GONE_MAX];
    uint32_t       pending_gone_n;

    /* The file as this process last read or wrote it: see "Several processes
     * on one token file". */
    int            lock_fd;          /* the lock file while held, else -1 */
    int            have_blob;        /* objects[] came from a blob, */
    uint8_t        blob_nonce[12];   /* with this nonce */
    int            stale;            /* a write failed: memory may be ahead */
    int            fail_unsaved;     /* a failed PIN is not in the file yet */
    int            file_seen;
    struct stat    file_st;
};

#define DEK_LEN   32
#define WRAP_LEN  (DEK_LEN + 16)   /* DEK + GCM tag */

/* Monotonic millisecond clock (independent of wall-time so throttle
 * cannot be bypassed by `date -s`). */
static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000);
}

/* Throttle delay after N failed attempts: 500 ms * 2^(N-1), capped. */
static uint64_t throttle_delay_ms(uint32_t fails) {
    if (fails == 0) return 0;
    uint64_t d = FHSM_PIN_THROTTLE_BASE_MS;
    for (uint32_t i = 1; i < fails && d < FHSM_PIN_THROTTLE_MAX_MS; ++i) {
        d *= 2;
    }
    return d > FHSM_PIN_THROTTLE_MAX_MS ? FHSM_PIN_THROTTLE_MAX_MS : d;
}

/* Sleep `ms` with t->mu and the file lock released; the caller holds t->mu
 * before and after, and must lock the file and look at the token again since
 * anything may have changed meanwhile.
 *
 * A PIN attempt inside the throttle waits instead of being refused. Up to
 * 2.5.0 it got FHSM_RV_PIN_THROTTLED; but a load re-imposes the delay from
 * the failure count, so a process that loads the token and presents the PIN
 * a few ms later -- pkcs11-tool, every command-line client -- found the
 * throttle running every time, and after a single wrong PIN the correct one
 * was refused in every new process, for good. Waiting keeps one attempt per
 * delay, and a restart still does not skip it. */
static void file_unlock(fhsm_token_t *t);
static void throttle_sleep(fhsm_token_t *t, uint64_t ms) {
    file_unlock(t);
    pthread_mutex_unlock(&t->mu);
    struct timespec ts = { (time_t)(ms / 1000), (long)(ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) != 0) { }
    pthread_mutex_lock(&t->mu);
}

/* ---------------------------------------------------------------------------
 * Persistence : write the JSON atomically (tmp + rename) so a power
 * loss never leaves a half-written token file.
 * ----------------------------------------------------------------------- */
/* ---------------------------------------------------------------------------
 * On-disk format : compact binary, fixed layout, single write.
 *
 *   Offset  Size  Field
 *      0      4   Magic   = "FHSM"
 *      4      4   Version = 1 (little-endian uint32)
 *      8     64   label   (null-padded ASCII)
 *     72     64   serial  (null-padded ASCII)
 *    136      4   pbkdf2_iter (little-endian uint32)
 *    140     16   salt_so
 *    156     12   so_wrap_nonce
 *    168     48   so_wrap_ct (DEK + 16-byte GCM tag)
 *    216     16   salt_user
 *    232     12   user_wrap_nonce
 *    244     48   user_wrap_ct
 *    292      1   user_initialized (0/1)
 *    293      4   failed_so       (LE uint32)
 *    297      4   failed_user     (LE uint32)
 *    301      8   throttle_so_until_ms   (LE uint64)
 *    309      8   throttle_user_until_ms (LE uint64)
 *
 *   Total = 317 bytes.
 *
 *  Rationale for binary over JSON : (a) fixed layout = constant-time
 *  parse, no allocator; (b) no base64 round-trip; (c) avoids parser
 *  complexity per CC EAL4+ ADV_TDS.3 "the simpler the better".
 * ----------------------------------------------------------------------- */
#define FHSM_TOK_MAGIC    "FHSM"
#define FHSM_TOK_VERSION  1u
#define FHSM_TOK_FILE_SZ  317

static void put_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v); p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static void put_u64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8*i));
}
static uint32_t get_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
/* No get_u64_le: nothing in the format is read back as a u64 any more. The
 * only two u64 fields were the throttle deadlines, which are now derived from
 * the failure count rather than stored -- see write_atomic(). put_u64_le stays
 * because those offsets are still written, as zero, to keep the layout fixed. */

/* ---------------------------------------------------------------------------
 * Object blob serialization. Each object is FHSM_OBJ_REC_SZ bytes :
 *
 *   Offset  Size  Field
 *      0     4    handle (LE u32)
 *      4     4    class
 *      8     4    key_type
 *     12     4    value_len
 *     16    64    label
 *     80    64    value (only first value_len bytes are meaningful)
 *    144    32    id
 *    176     4    id_len
 *    180     1    flags
 *    181     3    padding
 *
 *   Total = 184 bytes.
 *
 *  The blob is { u32 object_count ; u32 next_handle ; N × 184-byte recs }
 *  then AES-256-GCM(dek, nonce, AAD=serial, plaintext=blob). The encrypted
 *  blob is appended after the 317-byte header as :
 *      u32 ct_len ; u8 nonce[12] ; u8 ct[ct_len] ; u8 tag[16]
 * ----------------------------------------------------------------------- */
/* Record layout when FHSM_OBJ_VALUE_LEN = 5500 :
 *   handle(4) + class(4) + key_type(4) + value_len(4) +
 *   label(64) + value(5500) + id(32) + id_len(4) + flags(1) + pad(3)
 * = 16 + 64 + 5500 + 32 + 4 + 4 = 5620 bytes. */
#define FHSM_OBJ_REC_SZ   5620

/* v2 blob (#110) : variable-size records so certificates don't pay the
 * fixed 5500-byte value field. Layout :
 *   u32 magic = FHSM_OBJ_BLOB_V2_MAGIC | u32 count | u32 next_handle
 *   per record : u32 rec_len (bytes after this field)
 *                handle(4) class(4) key_type(4) value_len(4)
 *                label(64) id(32) id_len(4) flags(1) pad(3)
 *                value[value_len]
 * The magic cannot collide with a v1 blob, whose first field is
 * object_count <= FHSM_MAX_OBJECTS. v1 blobs remain readable ; every
 * write re-serializes as v2. Spec : docs/TOKEN_STORE_FORMAT.md. */
#define FHSM_OBJ_BLOB_V2_MAGIC 0xF5B20002u
#define FHSM_OBJ_REC_V2_FIXED  120u   /* bytes after rec_len, before value */

/* v3 blob (#125) : v2 plus the three metadata attributes that had nowhere to
 * live. Layout is v2's, with 84 bytes appended before the value :
 *   ... v2 fixed fields (120) ...
 *   start_date(8) start_date_len(1)
 *   end_date(8)   end_date_len(1)
 *   application(64) application_len(1)
 *   pad(1)
 *   value[value_len]
 *
 * The explicit length bytes are what separate "absent" from "set to empty" --
 * a reader cannot tell those apart from the payload alone, and they are
 * different answers.
 *
 * A fixed extension rather than a TLV blob: the alternative's only real
 * advantage was avoiding a v4 for the next attribute, and with no
 * compatibility burden a v4 is cheap. A third bounds-checked parser in this
 * module is not -- the first two each shipped with a bounds bug.
 *
 * v1 and v2 blobs stay readable. Keeping those readers costs no new code
 * (they exist and are exercised), and the failure mode of dropping them is not
 * a red test, it is an unreadable key. Every write emits v3. */
#define FHSM_OBJ_BLOB_V3_MAGIC 0xF5B30003u
#define FHSM_OBJ_REC_V3_FIXED  204u
#define FHSM_OBJ_APP_LEN       64u

/* v4 blob : the four per-object policy attributes, which were refused up to
 * now because they are variable-length and the record had no field for them.
 *
 *   ... v3 fixed fields (204) ...
 *   allowed_count(1) allowed[8]  (8 x u32 mechanism type)          33
 *   wrap_count(1)    wrap[4]     (4 x 56-byte entry)              225
 *   unwrap_count(1)  unwrap[4]                                    225
 *   derive_count(1)  derive[4]                                    225
 *   value[value_len]
 *
 * = 204 + 708 = 912 bytes of fixed record.
 *
 * ## The caps came from the corpus, not from taste
 *
 * Measured against pkcs11-check 0.2.0 before a line of this was written:
 * CKA_ALLOWED_MECHANISMS is sent with exactly one mechanism at all seventeen
 * literal sites (plus the empty list, which means "nothing is allowed" and is
 * a count of zero here); the three templates are sent with one or two entries
 * and never more. Eight and four are above what anything observed asks for.
 *
 * The first draft of this block capped the templates at eight (attribute,
 * boolean) pairs, which would have grown every record by 228 bytes and still
 * refused every nested-template test in the corpus -- because the corpus does
 * not send booleans. It sends CKA_LABEL, a byte string of 33 to 41 octets, and
 * CKA_KEY_TYPE, a CK_ULONG. The cap was never the risk; the value type was.
 *
 * Which is also what fhsm_parse_unwrap_template has been doing: it requires
 * ulValueLen == 1 before it looks at the attribute type at all, so its
 * "deliberately partial" support overlaps what the corpus sends by exactly
 * nothing.
 *
 * ## The entry
 *
 *   +0  u32 type       the CKA_ attribute this entry constrains
 *   +4  u8  kind       FHSM_POLICY_KIND_*
 *   +5  u8  len        significant bytes of value
 *   +6  u8  pad[2]
 *   +8  u8  value[48]  bool in value[0]; ulong as u64 LE; bytes over len
 *   = 56 bytes, 8-aligned.
 *
 * 48 is the longest label the corpus sends (41) with room, not a round number
 * chosen first and justified after.
 *
 * ## A cap is part of the format
 *
 * A later build that wants nine mechanisms or five entries must emit v5. It
 * must not write more of them into a v4 record: this reader refuses a count
 * above the cap, because unlike the unknown flags2 bit -- which a reader can
 * safely ignore -- a count it cannot store is a policy it would silently drop,
 * and a dropped policy reads as permission.
 *
 * v1, v2 and v3 stay readable and load with all four counts at zero, which is
 * what those records mean. Every write emits v4. */
/* The caps and the entry size are declared above fhsm_object_s, which needs
 * them to size its fields; only the on-disk constants live here. */
#define FHSM_OBJ_BLOB_V4_MAGIC   0xF5B40004u
#define FHSM_OBJ_REC_V4_FIXED \
    (FHSM_OBJ_REC_V3_FIXED \
     + 1u + FHSM_POLICY_MECH_MAX * 4u \
     + 3u * (1u + FHSM_POLICY_ATTR_MAX * FHSM_POLICY_ENTRY_SZ))

/* Pin the number the format documents. The writer places the value at
 * FHSM_OBJ_REC_V4_FIXED and the reader reads it from there; if an edit to a cap
 * moved one of them without the other, a key would be read as policy and a
 * policy as key. A changed size is a new format version, not a bigger v4. */
_Static_assert(FHSM_OBJ_REC_V4_FIXED == 912u, "v4 fixed record is 912 bytes");
_Static_assert(FHSM_POLICY_ENTRY_SZ == 8u + FHSM_POLICY_VALUE_MAX,
               "policy entry header is 8 bytes");

/* v5 blob : attributes that had no field. CKA_OBJECT_ID of a data object
 * (#38), CKA_KEY_GEN_MECHANISM of a generated key (#37 K3), and a
 * certificate's CKA_HASH_OF_SUBJECT_PUBLIC_KEY and
 * CKA_HASH_OF_ISSUER_PUBLIC_KEY, which were accepted at creation and could
 * not be read back (found by python-pkcs11's test_import_ca_certificate;
 * added before v5 was released, so v5 has a single layout).
 *
 *   ... v4 fixed fields (912) ...
 *   key_gen_mech(4)     the CKM_ that generated the key, u32 LE
 *   key_gen_set(1)      1 when key_gen_mech is recorded, else 0
 *   object_id_len(1)    <= 64
 *   pad(2)              zero
 *   object_id(64)       DER of the object identifier, over object_id_len
 *   hash_subj_len(1)    <= 64
 *   hash_iss_len(1)     <= 64
 *   pad(6)              zero
 *   hash_subj(64)       CKA_HASH_OF_SUBJECT_PUBLIC_KEY, over hash_subj_len
 *   hash_iss(64)        CKA_HASH_OF_ISSUER_PUBLIC_KEY, over hash_iss_len
 *   value[value_len]
 *
 * = 912 + 208 = 1120 bytes of fixed record.
 *
 * key_gen_set is a byte of its own because every mechanism number is a valid
 * value, CKM_RSA_PKCS_KEY_PAIR_GEN being zero: the field alone cannot say
 * "not recorded". CKA_OBJECT_ID needs no such byte. Its default is empty
 * (Table 20), so a length of zero is the answer for "never set" and for "set
 * to empty" alike.
 *
 * Neither field restricts anything, but an older build that rewrote the
 * record without them would drop what the caller stored, silently. Hence a
 * new magic: a build that predates v5 does not load the blob, so it never
 * writes it back (docs/TOKEN_STORE_FORMAT.md, checked with 2.7.0). v1 to v4 stay
 * readable and load with key_gen_set and object_id_len at zero, which is what
 * those records mean. Every write emits v5. */
#define FHSM_OBJ_BLOB_V5_MAGIC   0xF5B50005u
#define FHSM_OBJ_REC_V5_HASHES   (8u + FHSM_OBJ_OBJECT_ID_MAX)   /* offset of hash_subj_len */
#define FHSM_OBJ_REC_V5_EXT      (FHSM_OBJ_REC_V5_HASHES + 1u + 1u + 6u \
                                  + 2u * FHSM_OBJ_CERT_HASH_MAX)
#define FHSM_OBJ_REC_V5_FIXED    (FHSM_OBJ_REC_V4_FIXED + FHSM_OBJ_REC_V5_EXT)
_Static_assert(FHSM_OBJ_REC_V5_FIXED == 1120u, "v5 fixed record is 1120 bytes");
_Static_assert(FHSM_OBJ_CERT_HASH_MAX <= FHSM_OBJ_LABEL_LEN,
               "fhsm_token_object_get_meta copies the certificate hashes into a "
               "FHSM_OBJ_LABEL_LEN buffer");
_Static_assert(FHSM_OBJ_OBJECT_ID_MAX <= FHSM_OBJ_LABEL_LEN,
               "fhsm_token_object_get_meta copies CKA_OBJECT_ID into a "
               "FHSM_OBJ_LABEL_LEN buffer");

/* Upper bound of the objects-blob plaintext/ciphertext (GCM keeps
 * length) : the v2 bound (12 + 64 x (4 + 120 + 16384)), which also
 * covers the smaller v1 bound (8 + 64 x 5620). Used as the loader's
 * sanity cap. v1.4.0 wrongly capped at 65536, which bricked loading of
 * tokens holding more than 11 objects (see docs/TOKEN_STORE_FORMAT.md,
 * "Regression note"). */
#define FHSM_OBJ_BLOB_MAX \
    (12u + (uint32_t)FHSM_MAX_OBJECTS * (4u + FHSM_OBJ_REC_V5_FIXED + FHSM_OBJ_VALUE_MAX))

/* The public section, after the encrypted blob: the token's public objects
 * in clear, so that C_FindObjects and C_GetAttributeValue answer for them
 * before a login, as PKCS#11 asks of a public session.
 *
 *   u32  magic = FHSM_PUB_MAGIC
 *   u32  len
 *   u8   v4 blob plaintext[len]   (the public objects only)
 *
 * Public means CKA_PRIVATE=FALSE as C_GetAttributeValue reports it: public
 * keys and certificates, never sensitive. Nothing else is written there, and
 * the reader refuses a section holding anything else.
 *
 * The section is a copy. The encrypted blob stays the store: a login drops
 * this view and loads the blob, and every write that re-encrypts the blob
 * writes the section afresh from it. A build that predates the section reads
 * the blob by its own length and never looks past it, and drops the section
 * at its next write -- after which the token simply has no view before login,
 * as it had none before.
 *
 * Since 2.10.0 (#45) the section also holds the public token objects made
 * without a login, marked FHSM_OBJF3_PENDING, which are in no blob yet. A
 * write without the DEK keeps the blob as it is on disk and writes the section
 * afresh: its other records as they are on disk, and the pending objects from
 * memory. A token whose only objects are pending ones has no blob, and its
 * section starts right after the header; FHSM_PUB_MAGIC there, which is above
 * FHSM_OBJ_BLOB_MAX, cannot be read as a blob length. */
#define FHSM_PUB_MAGIC        0xF5B5B001u
#define FHSM_CKO_CERTIFICATE  0x01u
#define FHSM_CKO_PUBLIC_KEY   0x02u

#define FHSM_CKO_DATA         0x00u

#define FHSM_CKO_PRIVATE_KEY  0x03u
#define FHSM_CKO_SECRET_KEY   0x04u

/* CKA_PRIVATE as C_GetAttributeValue reports it: TRUE but for public keys,
 * certificates, and data objects, secret keys and private keys carrying
 * FHSM_OBJF3_PUBLIC. fhsm_obj_private in fhsm_pkcs11.c applies the same rule
 * to a handle. */
static int obj_is_private(const fhsm_object_t *o) {
    /* Domain parameters (2.10.0) are public, as public keys are: an older
     * build that predates them reads them as private, which is stricter. */
    if (o->class == FHSM_CKO_PUBLIC_KEY || o->class == FHSM_CKO_CERTIFICATE
        || o->class == 0x06u /* CKO_DOMAIN_PARAMETERS */)
        return 0;
    if ((o->class == FHSM_CKO_DATA || o->class == FHSM_CKO_SECRET_KEY
         || o->class == FHSM_CKO_PRIVATE_KEY)
        && (o->flags3 & FHSM_OBJF3_PUBLIC))
        return 0;
    return 1;
}

/* In the public section, and in the view before login: a token object that is
 * not private. A sensitive public key stays out, as it always has, and so
 * does a sensitive public secret key: the section is in clear, and a value
 * the caller asked to keep from being revealed is not written there. Such a
 * key is public, and is seen after a login.
 *
 * A private key stays out even when it is public and not sensitive (#45): its
 * value is a private key, and the module does not write one in clear to the
 * token file. A public private key that is a token object is therefore seen
 * after a login only; a session one, which is never written, is seen at once. */
static int obj_is_public(const fhsm_object_t *o) {
    return o->owner_session == 0
        && !obj_is_private(o)
        && !(o->flags & FHSM_OBJF_SENSITIVE)
        && o->class != FHSM_CKO_PRIVATE_KEY;
}

/* May `o` be changed now? A token object is in the encrypted store, so a
 * change needs the store loaded and the DEK to write it: not the public view
 * read before a login, not the store left in memory after a logout. A session
 * object is never written to the file, so a public one needs neither: PKCS#11
 * v3.2 §5.6 gives a public session read/write access to public session
 * objects (#45). A private one still needs the login it was made under. */
static int obj_pending(const fhsm_object_t *o);
static int obj_may_change(const fhsm_token_t *t, const fhsm_object_t *o) {
    if (t->dek_live && t->objects_loaded) return 1;
    /* A token object made without a login, still only in the section: it
     * stays changeable as long as it stays fit for the section (#45). */
    if (obj_pending(o)) return obj_is_public(o);
    return o->owner_session != 0 && !obj_is_private(o);
}

/* A public token object made without a login and not yet in the encrypted
 * store (FHSM_OBJF3_PENDING). */
static int obj_pending(const fhsm_object_t *o) {
    return o->owner_session == 0 && (o->flags3 & FHSM_OBJF3_PENDING) != 0;
}

static fhsm_rv_t write_atomic(fhsm_token_t *t);

/* What a setter answers, under t->mu, for a handle it did not find. Without
 * the store, FHSM_RV_USER_NOT_LOGGED_IN, as every setter answered before a
 * session object could be changed without a login: a handle that is not in
 * memory may be a private object the store has not loaded. */
static fhsm_rv_t obj_missing(const fhsm_token_t *t) {
    return (t->dek_live && t->objects_loaded) ? FHSM_RV_KEY_HANDLE_INVALID
                                              : FHSM_RV_USER_NOT_LOGGED_IN;
}

/* Persist a change to `o`. A session object is not in the file, so changing
 * one writes nothing; a token object rewrites the store. */
static fhsm_rv_t obj_commit(fhsm_token_t *t, const fhsm_object_t *o) {
    if (o->owner_session != 0) return FHSM_RV_OK;
    t->objects_dirty = 1;
    return write_atomic(t);
}

/* A pending object goes into the encrypted store. CKA_TRUSTED is cleared: it
 * was read from a section anyone who can write the file can write, and only
 * the SO sets it. A public session could not have set it either. */
static void pending_settle(fhsm_object_t *o) {
    o->flags3 &= (uint8_t)~FHSM_OBJF3_PENDING;
    o->flags  &= (uint8_t)~FHSM_OBJF_TRUSTED;
}

/* Remember a pending object this process destroys; see pending_gone. */
static void pending_forget(fhsm_token_t *t, const fhsm_object_t *o) {
    uint32_t k = t->pending_gone_n++ % FHSM_PENDING_GONE_MAX;
    memcpy(t->pending_gone[k].tag, o->obj_tag, FHSM_OBJ_TAG_LEN);
}

static int tag_set(const uint8_t *g) {
    for (uint32_t k = 0; k < FHSM_OBJ_TAG_LEN; ++k)
        if (g[k]) return 1;
    return 0;
}

/* Is the pending object `o`, read from the section on disk, one this process
 * holds already or destroyed? (Or `o` is itself in objects[], and the question
 * is whether another one there is the same.) Held: a token object with its tag -- the same
 * object, renamed or not, taken into the store or not; or a token object
 * without a tag of the same class, key type, value, label and CKA_ID: the
 * login of a process of an older build took it into the blob, and dropped its
 * tag. Two objects with a tag each are two objects, however alike. */
static int pending_held(const fhsm_token_t *t, const fhsm_object_t *o) {
    const int tagged = tag_set(o->obj_tag);
    for (uint32_t i = 0; i < t->object_count; ++i) {
        const fhsm_object_t *m = &t->objects[i];
        if (m == o || m->owner_session != 0) continue;
        if (tagged && memcmp(m->obj_tag, o->obj_tag, FHSM_OBJ_TAG_LEN) == 0)
            return 1;
        if (tagged && tag_set(m->obj_tag)) continue;
        if (m->class != o->class || m->key_type != o->key_type
            || m->value_len != o->value_len || m->id_len != o->id_len)
            continue;
        if (m->value_len && memcmp(m->value, o->value, m->value_len) != 0)
            continue;
        if (memcmp(m->label, o->label, FHSM_OBJ_LABEL_LEN) == 0
            && memcmp(m->id, o->id, o->id_len) == 0)
            return 1;
    }
    uint32_t n = t->pending_gone_n < FHSM_PENDING_GONE_MAX
                     ? t->pending_gone_n : FHSM_PENDING_GONE_MAX;
    for (uint32_t k = 0; tagged && k < n; ++k)
        if (memcmp(t->pending_gone[k].tag, o->obj_tag, FHSM_OBJ_TAG_LEN) == 0)
            return 1;
    return 0;
}

static int tag_taken(const fhsm_token_t *t, const uint8_t *g) {
    for (uint32_t i = 0; i < t->object_count; ++i)
        if (memcmp(t->objects[i].obj_tag, g, FHSM_OBJ_TAG_LEN) == 0) return 1;
    return 0;
}

static int handle_taken(const fhsm_token_t *t, uint32_t h) {
    for (uint32_t i = 0; i < t->object_count; ++i)
        if (t->objects[i].handle == h) return 1;
    return 0;
}

/* Does a token object other than `self` have this number in the file? */
static int sid_taken(const fhsm_token_t *t, uint32_t sid, const fhsm_object_t *self) {
    for (uint32_t i = 0; i < t->object_count; ++i)
        if (&t->objects[i] != self && t->objects[i].owner_session == 0
            && t->objects[i].sid == sid) return 1;
    return 0;
}

static int has_pending(const fhsm_token_t *t) {
    for (uint32_t i = 0; i < t->object_count; ++i)
        if (obj_pending(&t->objects[i])) return 1;
    return 0;
}

/* #125 large-object storage helpers. The per-object value is heap-owned;
 * these keep ownership sane across the struct-copy compaction pattern. */
/*
 * Released through fhsm_api_free_value rather than freed here: another
 * session may be between fhsm_token_object_get and its last use of this
 * pointer. Inside an EXCLUSIVE C_ call (or outside any) that cannot be, and it
 * is zeroized and freed at once; inside a SHARED one it is parked until no
 * call is in flight (#111-prep, include/fhsm_apilock.h). */
static void obj_free_value(fhsm_object_t *o) {
    if (o && o->value) {
        fhsm_api_free_value(o->value, o->value_len, o->value_secure);
        o->value = NULL;
        o->value_len = 0;
        o->value_secure = 0;
    }
}

/* Allocate an object's value, in the mlock'd secure heap when the object is
 * sensitive (#127).
 *
 * Before this, every decrypted value -- private keys included -- lived in a
 * plain malloc block. It was zeroized on free, but pageable while live: the
 * DEK was kept out of swap and the key material it protects was not. A module
 * that mlocks the vault key and leaves the private keys beside it in swappable
 * memory is protecting the safe and setting the jewels next to it.
 *
 * Arena exhaustion is a hard failure, never a quiet fallback to malloc. If the
 * module cannot keep a private key out of swap it does not load the key and
 * says so; CKR_DEVICE_MEMORY tells the operator to raise secure_heap_kb (#128
 * made that knob real). A silent fallback would be a guarantee that holds
 * until it quietly does not, which is the shape this whole series removes. */
static fhsm_rv_t obj_alloc_value(fhsm_object_t *o, size_t len, int sensitive) {
    o->value = NULL;
    o->value_secure = 0;
    if (len == 0) return FHSM_RV_OK;
    /* A private key goes to the secure heap whether or not it is sensitive:
     * since 2.8.0 one may be made CKA_SENSITIVE=FALSE, which lets its value be
     * read, and says nothing about leaving it pageable while it is held.
     * Callers set o->class before calling. */
    if (sensitive || o->class == FHSM_CKO_PRIVATE_KEY) {
        o->value = fhsm_secure_malloc(len);
        if (!o->value) return FHSM_RV_DEVICE_MEMORY;   /* raise secure_heap_kb */
        o->value_secure = 1;
    } else {
        o->value = malloc(len);
        if (!o->value) return FHSM_RV_HOST_MEMORY;
    }
    return FHSM_RV_OK;
}
/* An object that is sensitive has its value in the secure heap. CKA_SENSITIVE
 * is one-way FALSE->TRUE, so a value allocated in plain malloc can become
 * sensitive after the fact. Migrate it rather than leave the newly-sensitive
 * key pageable -- the guarantee has to follow the attribute, not the moment
 * of allocation (#127). The old block may be borrowed by a running C_Sign:
 * parked, not freed, until no call is in flight (#111-prep). */
static fhsm_rv_t obj_value_secure(fhsm_object_t *o) {
    if (!(o->flags & FHSM_OBJF_SENSITIVE) || o->value_secure
        || !o->value || !o->value_len) return FHSM_RV_OK;
    uint8_t *sec = fhsm_secure_malloc(o->value_len);
    if (!sec) return FHSM_RV_DEVICE_MEMORY;
    memcpy(sec, o->value, o->value_len);
    fhsm_api_free_value(o->value, o->value_len, 0);
    o->value = sec;
    o->value_secure = 1;
    return FHSM_RV_OK;
}

/* Free every object value slot (not just [0,object_count)) so partial
 * allocations from a failed load are also reclaimed, then reset count. */
static void objects_free_all(fhsm_token_t *t) {
    if (!t) return;
    for (uint32_t i = 0; i < FHSM_MAX_OBJECTS; ++i) obj_free_value(&t->objects[i]);
    t->object_count = 0;
}

/* Write one policy template's count and its entries at `p`, and return the
 * number of bytes written -- always 1 + FHSM_POLICY_ATTR_MAX * entry, so the
 * record stays fixed whether the template is present or not.
 *
 * Unused entry slots are written as zero rather than left as whatever the
 * caller's buffer held: the blob is encrypted as a whole, so a stale byte here
 * would be a byte of some other object's value carried into this record. */
static size_t put_policy_tmpl(uint8_t *p, uint8_t count,
                               const fhsm_policy_attr_t *a) {
    p[0] = count;
    size_t off = 1;
    for (uint32_t k = 0; k < FHSM_POLICY_ATTR_MAX; ++k) {
        uint8_t *e = p + off;
        memset(e, 0, FHSM_POLICY_ENTRY_SZ);
        if (k < count) {
            put_u32_le(e + 0, a[k].type);
            e[4] = a[k].kind;
            e[5] = a[k].len;
            /* a[k].len is bounded at the boundary that filled the struct, and
             * again on read; clamp here too rather than trust three layers to
             * agree forever. */
            uint8_t n = a[k].len > FHSM_POLICY_VALUE_MAX
                            ? (uint8_t)FHSM_POLICY_VALUE_MAX : a[k].len;
            memcpy(e + 8, a[k].value, n);
        }
        off += FHSM_POLICY_ENTRY_SZ;
    }
    return off;
}

/* Does `o` go into this serialization? Every token object for the encrypted
 * blob; only the public ones for the public section. */
static int obj_serialized(const fhsm_object_t *o, int public_only) {
    return public_only ? obj_is_public(o) : o->owner_session == 0;
}

/* Bytes serialize_objects() will write for the same arguments. */
static size_t serialized_size(const fhsm_token_t *t, int public_only) {
    size_t sz = 12;   /* magic + count + next_handle */
    for (uint32_t i = 0; i < t->object_count; ++i)
        if (obj_serialized(&t->objects[i], public_only))
            sz += 4 + FHSM_OBJ_REC_V5_FIXED + t->objects[i].value_len;
    return sz;
}

/* One v5 record at `out`, its length first. Returns the bytes written:
 * 4 + FHSM_OBJ_REC_V5_FIXED + the value's length. */
static size_t serialize_record(const fhsm_object_t *o, uint8_t *out) {
    uint32_t rec_len = FHSM_OBJ_REC_V5_FIXED + o->value_len;
    put_u32_le(out, rec_len);
    uint8_t *r = out + 4;
    put_u32_le(r + 0,  o->sid);
    put_u32_le(r + 4,  o->class);
    put_u32_le(r + 8,  o->key_type);
    put_u32_le(r + 12, o->value_len);
    memcpy(r + 16, o->label, FHSM_OBJ_LABEL_LEN);
    memcpy(r + 80, o->id,    32);
    put_u32_le(r + 112, o->id_len);
    r[116] = o->flags;
    r[117] = o->usage_flags;
    /* Was pad, written zero by every writer since v2. Now the third
     * flags byte -- see FHSM_OBJF3_* in fhsm_token.h. 119 stays pad. */
    r[118] = o->flags3; r[119] = 0;
    /* v3 metadata block. */
    memcpy(r + 120, o->start_date, 8);
    r[128] = o->start_date_len;
    memcpy(r + 129, o->end_date, 8);
    r[137] = o->end_date_len;
    memcpy(r + 138, o->application, FHSM_OBJ_APP_LEN);
    r[202] = o->application_len;
    /* Was pad, written zero. Now the second flags byte -- see
     * FHSM_OBJF2_* in fhsm_token.h for why zero still reads correctly on
     * records written before it meant anything. */
    r[203] = o->flags2;
    /* v4 policy block. */
    {
        uint8_t *p = r + FHSM_OBJ_REC_V3_FIXED;
        p[0] = o->allowed_count;
        for (uint32_t k = 0; k < FHSM_POLICY_MECH_MAX; ++k)
            put_u32_le(p + 1 + k * 4,
                       k < o->allowed_count ? o->allowed[k] : 0u);
        size_t q = 1 + FHSM_POLICY_MECH_MAX * 4;
        q += put_policy_tmpl(p + q, o->wrap_count,   o->wrap);
        q += put_policy_tmpl(p + q, o->unwrap_count, o->unwrap);
        q += put_policy_tmpl(p + q, o->derive_count, o->derive);
        (void)q;   /* size is fixed by construction; see the _Static_assert
                    * beside FHSM_OBJ_REC_V4_FIXED */
    }
    /* v5 block. The unused end of object_id is written as zero, for the
     * reason put_policy_tmpl gives for its unused entries. */
    {
        uint8_t *p = r + FHSM_OBJ_REC_V4_FIXED;
        uint8_t n = o->object_id_len > FHSM_OBJ_OBJECT_ID_MAX
                        ? (uint8_t)FHSM_OBJ_OBJECT_ID_MAX : o->object_id_len;
        memset(p, 0, FHSM_OBJ_REC_V5_EXT);
        put_u32_le(p + 0, o->keygen_set ? o->keygen_mech : 0u);
        p[4] = o->keygen_set ? 1 : 0;
        p[5] = n;
        memcpy(p + 8, o->object_id, n);
        uint8_t *q = p + FHSM_OBJ_REC_V5_HASHES;
        uint8_t hs = o->hash_subj_len > FHSM_OBJ_CERT_HASH_MAX
                         ? (uint8_t)FHSM_OBJ_CERT_HASH_MAX : o->hash_subj_len;
        uint8_t hi = o->hash_iss_len > FHSM_OBJ_CERT_HASH_MAX
                         ? (uint8_t)FHSM_OBJ_CERT_HASH_MAX : o->hash_iss_len;
        q[0] = hs;
        q[1] = hi;
        /* The pad after the two lengths: the object's tag. */
        memcpy(q + 2, o->obj_tag, FHSM_OBJ_TAG_LEN);
        memcpy(q + 8, o->hash_subj, hs);
        memcpy(q + 8 + FHSM_OBJ_CERT_HASH_MAX, o->hash_iss, hi);
    }
    memcpy(r + FHSM_OBJ_REC_V5_FIXED, o->value, o->value_len);
    return 4 + (size_t)rec_len;
}

static size_t serialize_objects(const fhsm_token_t *t, uint8_t *out,
                                int public_only) {
    /* v5 writer. Returns the number of bytes written. */
    put_u32_le(out + 0, FHSM_OBJ_BLOB_V5_MAGIC);
    /* Persist only token objects (owner_session == 0) ; session objects
     * live in memory for the lifetime of their session and are never
     * written to disk. Count them first for the header. */
    uint32_t token_count = 0;
    for (uint32_t i = 0; i < t->object_count; ++i)
        if (obj_serialized(&t->objects[i], public_only)) token_count++;
    put_u32_le(out + 4, token_count);
    put_u32_le(out + 8, t->next_sid);
    size_t off = 12;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        const fhsm_object_t *o = &t->objects[i];
        if (!obj_serialized(o, public_only)) continue;
        off += serialize_record(o, out + off);
    }
    return off;
}

/* Legacy fixed-record blobs written by v1.4.x and earlier. */
static fhsm_rv_t parse_objects_v1(fhsm_token_t *t, const uint8_t *buf, size_t len) {
    uint32_t count = get_u32_le(buf + 0);
    if (count > FHSM_MAX_OBJECTS) return FHSM_RV_FUNCTION_FAILED;
    uint32_t next_h = get_u32_le(buf + 4);
    size_t need = 8 + (size_t)count * FHSM_OBJ_REC_SZ;
    if (len < need) return FHSM_RV_FUNCTION_FAILED;
    const size_t OFF_LABEL  = 16;
    const size_t OFF_VALUE  = OFF_LABEL + FHSM_OBJ_LABEL_LEN;
    const size_t OFF_ID     = OFF_VALUE + FHSM_OBJ_VALUE_LEN;
    const size_t OFF_IDLEN  = OFF_ID + 32;
    const size_t OFF_FLAGS  = OFF_IDLEN + 4;
    size_t off = 8;
    for (uint32_t i = 0; i < count; ++i) {
        fhsm_object_t *o = &t->objects[i];
        memset(o, 0, sizeof(*o));
        o->handle    = get_u32_le(buf + off + 0);
        o->class     = get_u32_le(buf + off + 4);
        o->key_type  = get_u32_le(buf + off + 8);
        o->value_len = get_u32_le(buf + off + 12);
        if (o->value_len > FHSM_OBJ_VALUE_LEN) return FHSM_RV_FUNCTION_FAILED;
        memcpy(o->label, buf + off + OFF_LABEL, FHSM_OBJ_LABEL_LEN);
        memcpy(o->id,    buf + off + OFF_ID,    32);
        o->id_len = get_u32_le(buf + off + OFF_IDLEN);
        if (o->id_len > 32) return FHSM_RV_FUNCTION_FAILED;
        /* Flags before the value: obj_alloc_value needs to know whether this
         * object is sensitive to pick the allocator (#127). */
        o->flags  = buf[off + OFF_FLAGS];
        if (o->value_len) {
            fhsm_rv_t ar = obj_alloc_value(o, o->value_len,
                                            (o->flags & FHSM_OBJF_SENSITIVE) != 0);
            if (ar != FHSM_RV_OK) return ar;
            memcpy(o->value, buf + off + OFF_VALUE, o->value_len);
        }
        off += FHSM_OBJ_REC_SZ;
    }
    t->object_count = count;
    t->next_handle  = next_h;
    return FHSM_RV_OK;
}

/* v2 variable-record blobs (#110). Every record is bounds-checked
 * before any copy ; a malformed record rejects the whole blob (the GCM
 * tag already authenticates it, so corruption here means a logic bug,
 * not an attacker). */
static fhsm_rv_t parse_objects_v2(fhsm_token_t *t, const uint8_t *buf, size_t len) {
    uint32_t count = get_u32_le(buf + 4);
    if (count > FHSM_MAX_OBJECTS) return FHSM_RV_FUNCTION_FAILED;
    uint32_t next_h = get_u32_le(buf + 8);
    size_t off = 12;
    for (uint32_t i = 0; i < count; ++i) {
        if (off + 4 > len) return FHSM_RV_FUNCTION_FAILED;
        uint32_t rec_len = get_u32_le(buf + off); off += 4;
        if (rec_len < FHSM_OBJ_REC_V2_FIXED
            || rec_len > FHSM_OBJ_REC_V2_FIXED + FHSM_OBJ_VALUE_MAX
            || off + rec_len > len) return FHSM_RV_FUNCTION_FAILED;
        fhsm_object_t *o = &t->objects[i];
        memset(o, 0, sizeof(*o));
        o->handle    = get_u32_le(buf + off + 0);
        o->class     = get_u32_le(buf + off + 4);
        o->key_type  = get_u32_le(buf + off + 8);
        o->value_len = get_u32_le(buf + off + 12);
        if (o->value_len != rec_len - FHSM_OBJ_REC_V2_FIXED)
            return FHSM_RV_FUNCTION_FAILED;
        memcpy(o->label, buf + off + 16, FHSM_OBJ_LABEL_LEN);
        memcpy(o->id,    buf + off + 80, 32);
        o->id_len = get_u32_le(buf + off + 112);
        if (o->id_len > 32) return FHSM_RV_FUNCTION_FAILED;
        o->flags  = buf[off + 116];
        o->usage_flags = buf[off + 117];
        if (o->value_len) {
            fhsm_rv_t ar = obj_alloc_value(o, o->value_len,
                                            (o->flags & FHSM_OBJF_SENSITIVE) != 0);
            if (ar != FHSM_RV_OK) return ar;
            memcpy(o->value, buf + off + FHSM_OBJ_REC_V2_FIXED, o->value_len);
        }
        off += rec_len;
    }
    t->object_count = count;
    t->next_handle  = next_h;
    return FHSM_RV_OK;
}

/* v3 variable-record blobs (#125). Identical to v2 up to offset 120, then the
 * metadata block. Same discipline as v2: every record is bounds-checked before
 * any copy, and a malformed record rejects the whole blob. */
static fhsm_rv_t parse_objects_v3(fhsm_token_t *t, const uint8_t *buf, size_t len) {
    uint32_t count = get_u32_le(buf + 4);
    if (count > FHSM_MAX_OBJECTS) return FHSM_RV_FUNCTION_FAILED;
    uint32_t next_h = get_u32_le(buf + 8);
    size_t off = 12;
    for (uint32_t i = 0; i < count; ++i) {
        if (off + 4 > len) return FHSM_RV_FUNCTION_FAILED;
        uint32_t rec_len = get_u32_le(buf + off); off += 4;
        if (rec_len < FHSM_OBJ_REC_V3_FIXED
            || rec_len > FHSM_OBJ_REC_V3_FIXED + FHSM_OBJ_VALUE_MAX
            || off + rec_len > len) return FHSM_RV_FUNCTION_FAILED;
        fhsm_object_t *o = &t->objects[i];
        memset(o, 0, sizeof(*o));
        o->handle    = get_u32_le(buf + off + 0);
        o->class     = get_u32_le(buf + off + 4);
        o->key_type  = get_u32_le(buf + off + 8);
        o->value_len = get_u32_le(buf + off + 12);
        if (o->value_len != rec_len - FHSM_OBJ_REC_V3_FIXED)
            return FHSM_RV_FUNCTION_FAILED;
        memcpy(o->label, buf + off + 16, FHSM_OBJ_LABEL_LEN);
        memcpy(o->id,    buf + off + 80, 32);
        o->id_len = get_u32_le(buf + off + 112);
        if (o->id_len > 32) return FHSM_RV_FUNCTION_FAILED;
        o->flags       = buf[off + 116];
        o->usage_flags = buf[off + 117];
        /* Metadata. The stored lengths are attacker-irrelevant here (the GCM
         * tag already authenticated the blob) but a corrupt length would index
         * past the field, so they are clamped rather than trusted. */
        memcpy(o->start_date, buf + off + 120, 8);
        o->start_date_len = buf[off + 128];
        if (o->start_date_len > 8) return FHSM_RV_FUNCTION_FAILED;
        memcpy(o->end_date, buf + off + 129, 8);
        o->end_date_len = buf[off + 137];
        if (o->end_date_len > 8) return FHSM_RV_FUNCTION_FAILED;
        memcpy(o->application, buf + off + 138, FHSM_OBJ_APP_LEN);
        o->application_len = buf[off + 202];
        if (o->application_len > FHSM_OBJ_APP_LEN) return FHSM_RV_FUNCTION_FAILED;
        /* Offset 203 was a pad byte written zero until 2026-09-19 and read by
         * nobody. It is the second flags byte now, and because its bits are
         * negative -- set = restricted -- a record written when it was pad
         * loads as "no restriction", which is what it meant. No version bump
         * and no migration: the whole compatibility story is the polarity.
         *
         * Not validated against a mask. Refusing a record for an unknown bit
         * would make a token written by a later build unreadable by this one,
         * which is a worse failure than ignoring a flag we do not understand
         * -- the reader has no way to act on it either way. */
        o->flags2 = buf[off + 203];
        if (o->value_len) {
            fhsm_rv_t ar = obj_alloc_value(o, o->value_len,
                                            (o->flags & FHSM_OBJF_SENSITIVE) != 0);
            if (ar != FHSM_RV_OK) return ar;
            memcpy(o->value, buf + off + FHSM_OBJ_REC_V3_FIXED, o->value_len);
        }
        off += rec_len;
    }
    t->object_count = count;
    t->next_handle  = next_h;
    return FHSM_RV_OK;
}

/* Read one policy template. `p` points at the count byte, and the caller has
 * already bounds-checked the whole record, so the only thing left to refuse is
 * a count or a length the fixed field cannot hold.
 *
 * Refusing rather than clamping: a clamped count silently drops a restriction,
 * and a dropped restriction reads as permission. That is the one direction in
 * which being lenient is unsafe. */
static fhsm_rv_t get_policy_tmpl(const uint8_t *p, uint8_t *out_count,
                                  fhsm_policy_attr_t *a) {
    uint8_t count = p[0];
    if (count > FHSM_POLICY_ATTR_MAX) return FHSM_RV_FUNCTION_FAILED;
    size_t off = 1;
    for (uint32_t k = 0; k < FHSM_POLICY_ATTR_MAX; ++k) {
        if (k < count) {
            const uint8_t *e = p + off;
            a[k].type = get_u32_le(e + 0);
            a[k].kind = e[4];
            a[k].len  = e[5];
            if (a[k].len > FHSM_POLICY_VALUE_MAX) return FHSM_RV_FUNCTION_FAILED;
            if (a[k].kind == FHSM_POLICY_KIND_NONE
                || a[k].kind > FHSM_POLICY_KIND_BYTES)
                return FHSM_RV_FUNCTION_FAILED;
            memcpy(a[k].value, e + 8, FHSM_POLICY_VALUE_MAX);
        } else {
            memset(&a[k], 0, sizeof(a[k]));
        }
        off += FHSM_POLICY_ENTRY_SZ;
    }
    *out_count = count;
    return FHSM_RV_OK;
}

/* v4 and v5 variable-record blobs. Identical to v3 up to offset 204, then the
 * policy block; a v5 record has its 72-byte block after that. Same
 * discipline: the record is bounds-checked before any copy, and a malformed
 * record rejects the whole blob rather than yielding a half-read object whose
 * missing half is a permission.
 *
 * One reader for both, told the size of the fixed part: the two formats
 * differ by a block at the end of it, and a second copy of the 912 bytes of
 * field reads above would be a second place for an offset to be wrong. */
/* One v4 or v5 record at `r`, after its length, into `o`, zeroed by the
 * caller. `rec_len` is bounded by the caller. On failure a value may have been
 * allocated: the caller frees it. */
static fhsm_rv_t parse_record_fields(fhsm_object_t *o, const uint8_t *r,
                                     uint32_t rec_len, uint32_t fixed) {
    o->handle    = get_u32_le(r + 0);
    o->sid       = o->handle;
    o->class     = get_u32_le(r + 4);
    o->key_type  = get_u32_le(r + 8);
    o->value_len = get_u32_le(r + 12);
    if (o->value_len != rec_len - fixed)
        return FHSM_RV_FUNCTION_FAILED;
    memcpy(o->label, r + 16, FHSM_OBJ_LABEL_LEN);
    memcpy(o->id,    r + 80, 32);
    o->id_len = get_u32_le(r + 112);
    if (o->id_len > 32) return FHSM_RV_FUNCTION_FAILED;
    o->flags       = r[116];
    o->usage_flags = r[117];
    memcpy(o->start_date, r + 120, 8);
    o->start_date_len = r[128];
    if (o->start_date_len > 8) return FHSM_RV_FUNCTION_FAILED;
    memcpy(o->end_date, r + 129, 8);
    o->end_date_len = r[137];
    if (o->end_date_len > 8) return FHSM_RV_FUNCTION_FAILED;
    memcpy(o->application, r + 138, FHSM_OBJ_APP_LEN);
    o->application_len = r[202];
    if (o->application_len > FHSM_OBJ_APP_LEN) return FHSM_RV_FUNCTION_FAILED;
    o->flags2 = r[203];
    o->flags3 = r[118];
    /* Policy block. */
    {
        const uint8_t *p = r + FHSM_OBJ_REC_V3_FIXED;
        o->allowed_count = p[0];
        if (o->allowed_count > FHSM_POLICY_MECH_MAX)
            return FHSM_RV_FUNCTION_FAILED;
        for (uint32_t k = 0; k < FHSM_POLICY_MECH_MAX; ++k)
            o->allowed[k] = get_u32_le(p + 1 + k * 4);
        size_t q = 1 + FHSM_POLICY_MECH_MAX * 4;
        fhsm_rv_t rv;
        rv = get_policy_tmpl(p + q, &o->wrap_count,   o->wrap);
        if (rv != FHSM_RV_OK) return rv;
        q += 1 + FHSM_POLICY_ATTR_MAX * FHSM_POLICY_ENTRY_SZ;
        rv = get_policy_tmpl(p + q, &o->unwrap_count, o->unwrap);
        if (rv != FHSM_RV_OK) return rv;
        q += 1 + FHSM_POLICY_ATTR_MAX * FHSM_POLICY_ENTRY_SZ;
        rv = get_policy_tmpl(p + q, &o->derive_count, o->derive);
        if (rv != FHSM_RV_OK) return rv;
    }
    /* v5 block. A v4 record has none: no mechanism recorded, and an
     * empty CKA_OBJECT_ID, which the memset above already says. */
    if (fixed == FHSM_OBJ_REC_V5_FIXED) {
        const uint8_t *p = r + FHSM_OBJ_REC_V4_FIXED;
        if (p[4] > 1 || p[5] > FHSM_OBJ_OBJECT_ID_MAX)
            return FHSM_RV_FUNCTION_FAILED;
        o->keygen_set    = p[4];
        o->keygen_mech   = o->keygen_set ? get_u32_le(p + 0) : 0u;
        o->object_id_len = p[5];
        memcpy(o->object_id, p + 8, o->object_id_len);
        const uint8_t *q = p + FHSM_OBJ_REC_V5_HASHES;
        if (q[0] > FHSM_OBJ_CERT_HASH_MAX || q[1] > FHSM_OBJ_CERT_HASH_MAX)
            return FHSM_RV_FUNCTION_FAILED;
        o->hash_subj_len = q[0];
        o->hash_iss_len  = q[1];
        memcpy(o->obj_tag, q + 2, FHSM_OBJ_TAG_LEN);
        memcpy(o->hash_subj, q + 8, o->hash_subj_len);
        memcpy(o->hash_iss, q + 8 + FHSM_OBJ_CERT_HASH_MAX, o->hash_iss_len);
    }
    return FHSM_RV_OK;
}

/* The same, with the value copied. */
static fhsm_rv_t parse_record(fhsm_object_t *o, const uint8_t *r,
                              uint32_t rec_len, uint32_t fixed) {
    fhsm_rv_t rv = parse_record_fields(o, r, rec_len, fixed);
    if (rv != FHSM_RV_OK) return rv;
    if (o->value_len) {
        fhsm_rv_t ar = obj_alloc_value(o, o->value_len,
                                        (o->flags & FHSM_OBJF_SENSITIVE) != 0);
        if (ar != FHSM_RV_OK) return ar;
        memcpy(o->value, r + fixed, o->value_len);
    }
    return FHSM_RV_OK;
}

static fhsm_rv_t parse_objects_v4(fhsm_token_t *t, const uint8_t *buf, size_t len,
                                  uint32_t fixed) {
    uint32_t count = get_u32_le(buf + 4);
    if (count > FHSM_MAX_OBJECTS) return FHSM_RV_FUNCTION_FAILED;
    uint32_t next_h = get_u32_le(buf + 8);
    size_t off = 12;
    for (uint32_t i = 0; i < count; ++i) {
        if (off + 4 > len) return FHSM_RV_FUNCTION_FAILED;
        uint32_t rec_len = get_u32_le(buf + off); off += 4;
        if (rec_len < fixed
            || rec_len > fixed + FHSM_OBJ_VALUE_MAX
            || off + rec_len > len) return FHSM_RV_FUNCTION_FAILED;
        fhsm_object_t *o = &t->objects[i];
        memset(o, 0, sizeof(*o));
        fhsm_rv_t pr = parse_record(o, buf + off, rec_len, fixed);
        if (pr != FHSM_RV_OK) return pr;
        off += rec_len;
    }
    t->object_count = count;
    t->next_handle  = next_h;
    return FHSM_RV_OK;
}

static fhsm_rv_t parse_objects(fhsm_token_t *t, const uint8_t *buf, size_t len) {
    if (len < 8) return FHSM_RV_FUNCTION_FAILED;
    uint32_t magic = get_u32_le(buf);
    if (magic == FHSM_OBJ_BLOB_V5_MAGIC) {
        if (len < 12) return FHSM_RV_FUNCTION_FAILED;
        return parse_objects_v4(t, buf, len, FHSM_OBJ_REC_V5_FIXED);
    }
    if (magic == FHSM_OBJ_BLOB_V4_MAGIC) {
        if (len < 12) return FHSM_RV_FUNCTION_FAILED;
        return parse_objects_v4(t, buf, len, FHSM_OBJ_REC_V4_FIXED);
    }
    if (magic == FHSM_OBJ_BLOB_V3_MAGIC) {
        if (len < 12) return FHSM_RV_FUNCTION_FAILED;
        return parse_objects_v3(t, buf, len);
    }
    if (magic == FHSM_OBJ_BLOB_V2_MAGIC) {
        if (len < 12) return FHSM_RV_FUNCTION_FAILED;
        return parse_objects_v2(t, buf, len);
    }
    /* Neither magic : a v1 blob, whose first field is object_count. Kept
     * readable; nothing writes this format any more. */
    return parse_objects_v1(t, buf, len);
}

/* ---------------------------------------------------------------------------
 * Several processes on one token file.
 *
 * Every process holds the token in memory and a change rewrites the whole
 * file. Until 2.12.0 it was rewritten from that memory alone, as it had been
 * read at the login: the keys another process had made since were gone, the
 * ones it had destroyed came back, and so did the PIN it had changed and the
 * failed logins it had counted. Only the pending objects of a public session
 * were merged (#45).
 *
 * A change is now made in three steps, under a lock on `<path>.lock` that
 * every process takes: read what the others wrote, make the change, write.
 * Between two changes the memory of a process holds nothing the file does
 * not, so there is nothing to merge: what the file says is taken.
 *
 *  - token_edit_begin / token_unlock bracket a change. A session object is
 *    never in the file, and changing one takes no lock and reads nothing.
 *  - token_sync reads the file. It costs two short reads when the encrypted
 *    store has not changed, which its nonce tells: every write of it draws a
 *    fresh one.
 *  - token_refresh is the same for a search, without the lock: the file is
 *    replaced by rename, so one open sees one version of it. It does nothing
 *    while the file is the one last seen.
 *
 * An object is named in the file by the number it was given there (`sid`),
 * and to the application by its handle. The two are the same for most
 * objects, and cannot be for all: a session object here and a token object
 * made by another process take the same next number. The file keeps its
 * format: `sid` is what the record's handle field holds.
 *
 * All the processes must run a version that does this. An older one takes no
 * lock and rewrites the file from its memory.
 * ----------------------------------------------------------------------- */

/* The lock file is never removed, so that two processes cannot hold two
 * different ones; one removed by hand meanwhile is noticed and opened again.
 * flock(2) rather than fcntl(2): it belongs to the open file, so closing
 * another descriptor of the same file does not drop it, and two tokens of one
 * process exclude each other as two processes do. Held for the time of one
 * change, a login's PBKDF2 included: attempts made in several processes are
 * counted one after the other. */
static fhsm_rv_t file_lock(fhsm_token_t *t) {
    if (t->lock_fd >= 0) return FHSM_RV_OK;
    char name[600];
    snprintf(name, sizeof(name), "%s.lock", t->path);
    for (;;) {
        int fd = open(name, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0) return FHSM_RV_FUNCTION_FAILED;
        int r;
        do r = flock(fd, LOCK_EX); while (r != 0 && errno == EINTR);
        if (r != 0) { close(fd); return FHSM_RV_FUNCTION_FAILED; }
        struct stat a, b;
        if (fstat(fd, &a) != 0) { close(fd); return FHSM_RV_FUNCTION_FAILED; }
        if (stat(name, &b) == 0 && a.st_dev == b.st_dev && a.st_ino == b.st_ino) {
            t->lock_fd = fd;
            return FHSM_RV_OK;
        }
        close(fd);
    }
}

/* LOCK_UN and not only close(): a child forked meanwhile by another thread
 * holds a copy of the descriptor, and would hold the lock with it. */
static void file_unlock(fhsm_token_t *t) {
    if (t->lock_fd < 0) return;
    (void)flock(t->lock_fd, LOCK_UN);
    close(t->lock_fd);
    t->lock_fd = -1;
}

static void token_unlock(fhsm_token_t *t) {
    file_unlock(t);
    pthread_mutex_unlock(&t->mu);
}

/* The fields of the header, all but the magic and version its caller has
 * checked. Written only where they differ: fhsm_token_label and
 * fhsm_token_serial hand out pointers to two of them. */
static void header_take(fhsm_token_t *t, const uint8_t *buf) {
    if (memcmp(t->label, buf + 8, sizeof(t->label)) != 0) {
        memcpy(t->label, buf + 8, sizeof(t->label));
        t->label[sizeof(t->label) - 1] = '\0';
    }
    if (memcmp(t->serial, buf + 72, sizeof(t->serial)) != 0) {
        memcpy(t->serial, buf + 72, sizeof(t->serial));
        t->serial[sizeof(t->serial) - 1] = '\0';
    }
    t->pbkdf2_iter = get_u32_le(buf + 136);
    memcpy(t->salt_so,         buf + 140, 16);
    memcpy(t->so_wrap_nonce,   buf + 156, 12);
    memcpy(t->so_wrap_ct,      buf + 168, 48);
    memcpy(t->salt_user,       buf + 216, 16);
    memcpy(t->user_wrap_nonce, buf + 232, 12);
    memcpy(t->user_wrap_ct,    buf + 244, 48);
    t->user_initialized = buf[292] ? 1 : 0;
    /* The throttle is derived from the failure count, never read from the
     * file -- see the note in write_file(). A count that is not the one this
     * process knew, at load or because another process counted since, imposes
     * its delay afresh: a restart, or a second process, must not be a way to
     * skip the wait a failure earned. The exponential curve is bounded at
     * FHSM_PIN_THROTTLE_MAX_MS, so the delay is at most a minute. */
    const uint32_t fso = get_u32_le(buf + 293), fus = get_u32_le(buf + 297);
    const uint64_t base = now_ms();
    /* A lower count is another process's successful login -- unless a failure
     * counted here never reached the file, which then knows less than this
     * process. Without the lock that cannot be told apart. */
    const int may_lower = t->lock_fd >= 0 && !t->fail_unsaved;
    if (fso > t->failed_so || (fso < t->failed_so && may_lower)) {
        t->failed_so = fso;
        t->throttle_so_until_ms = fso ? base + throttle_delay_ms(fso) : 0;
    }
    if (fus > t->failed_user || (fus < t->failed_user && may_lower)) {
        t->failed_user = fus;
        t->throttle_user_until_ms = fus ? base + throttle_delay_ms(fus) : 0;
    }
}

/* Remove objects[i], whose place the last one takes. */
static void obj_remove(fhsm_token_t *t, uint32_t i) {
    obj_free_value(&t->objects[i]);
    fhsm_zeroize(&t->objects[i], sizeof(t->objects[i]));
    if (i != t->object_count - 1) {
        t->objects[i] = t->objects[t->object_count - 1];
        fhsm_zeroize(&t->objects[t->object_count - 1], sizeof(t->objects[0]));
    }
    t->object_count--;
}

/* Another process re-initialized the token (its serial is new): the token
 * this process was logged in to no longer exists. Its DEK opens nothing and
 * its objects are destroyed; the login ends with them, as C_Logout ends it,
 * and the private session objects go too. */
static void token_replaced(fhsm_token_t *t) {
    if (t->dek) fhsm_zeroize(t->dek, DEK_LEN);
    t->dek_live  = 0;
    t->logged_in = FHSM_ROLE_NONE;
    for (uint32_t i = 0; i < t->object_count; ) {
        const fhsm_object_t *o = &t->objects[i];
        if (o->owner_session == 0 || obj_is_private(o)) obj_remove(t, i);
        else i++;
    }
    t->objects_loaded = 0;
    t->objects_public = 0;
    t->have_blob      = 0;
    t->next_sid       = 1;
    t->ident_below    = 0;
    t->pending_gone_n = 0;
}

/* The records of a decrypted store or of a public section, one at a time. A
 * v4 or v5 record is read where it lies, its value not copied: a second copy
 * of every sensitive value would not fit in the secure heap. The older
 * formats are parsed whole by their own functions, into a token of their own
 * whose values are then moved. */
typedef struct {
    const uint8_t *buf;
    size_t         len, off;
    uint32_t       fixed, count, i;
    uint32_t       next;       /* the next number to give, as the file has it */
    fhsm_token_t  *old;
} rec_iter_t;

/* `buf` NULL is a token with no record. */
static fhsm_rv_t rec_open(rec_iter_t *it, const uint8_t *buf, size_t len) {
    memset(it, 0, sizeof(*it));
    it->next = 1;
    if (!buf) return FHSM_RV_OK;
    if (len < 12) return FHSM_RV_FUNCTION_FAILED;
    const uint32_t magic = get_u32_le(buf);
    if (magic == FHSM_OBJ_BLOB_V5_MAGIC || magic == FHSM_OBJ_BLOB_V4_MAGIC) {
        it->buf   = buf;
        it->len   = len;
        it->off   = 12;
        it->fixed = magic == FHSM_OBJ_BLOB_V5_MAGIC ? FHSM_OBJ_REC_V5_FIXED
                                                    : FHSM_OBJ_REC_V4_FIXED;
        it->count = get_u32_le(buf + 4);
        it->next  = get_u32_le(buf + 8);
        return it->count > FHSM_MAX_OBJECTS ? FHSM_RV_FUNCTION_FAILED : FHSM_RV_OK;
    }
    it->old = calloc(1, sizeof(*it->old));
    if (!it->old) return FHSM_RV_HOST_MEMORY;
    fhsm_rv_t rv = parse_objects(it->old, buf, len);
    it->count = it->old->object_count;
    it->next  = it->old->next_handle;
    return rv;
}

static void rec_rewind(rec_iter_t *it) { it->i = 0; it->off = 12; }

static void rec_close(rec_iter_t *it) {
    if (!it->old) return;
    objects_free_all(it->old);
    fhsm_zeroize(it->old, sizeof(*it->old));
    free(it->old);
    it->old = NULL;
}

/* The next record's fields into `o`, its value left at *val. *own is the
 * object that owns the value, for the older formats, else NULL. */
static fhsm_rv_t rec_next(rec_iter_t *it, fhsm_object_t *o, const uint8_t **val,
                          fhsm_object_t **own) {
    *own = NULL;
    if (it->old) {
        *own = &it->old->objects[it->i++];
        *o   = **own;
        *val = o->value;
        o->value = NULL;
        o->value_secure = 0;
        o->sid = o->handle;
        return FHSM_RV_OK;
    }
    if (it->off + 4 > it->len) return FHSM_RV_FUNCTION_FAILED;
    const uint32_t rl = get_u32_le(it->buf + it->off);
    it->off += 4;
    if (rl < it->fixed || rl > it->fixed + FHSM_OBJ_VALUE_MAX
        || it->off + rl > it->len) return FHSM_RV_FUNCTION_FAILED;
    const uint8_t *r = it->buf + it->off;
    it->off += rl;
    it->i++;
    memset(o, 0, sizeof(*o));
    *val = r + it->fixed;
    return parse_record_fields(o, r, rl, it->fixed);
}

/* Is there a pending record with this tag in the section `sec`? */
static int section_has_pending(const uint8_t *sec, size_t len, const uint8_t *tag) {
    if (!sec || len < 12 || !tag_set(tag)
        || get_u32_le(sec) != FHSM_OBJ_BLOB_V5_MAGIC) return 0;
    const uint32_t count = get_u32_le(sec + 4);
    size_t off = 12;
    for (uint32_t i = 0; i < count; ++i) {
        if (off + 4 > len) break;
        const uint32_t rl = get_u32_le(sec + off);
        off += 4;
        if (rl < FHSM_OBJ_REC_V5_FIXED || off + rl > len) break;
        const uint8_t *r = sec + off;
        off += rl;
        if ((r[118] & FHSM_OBJF3_PENDING)
            && memcmp(r + FHSM_OBJ_REC_V4_FIXED + FHSM_OBJ_REC_V5_HASHES + 2, tag,
                      FHSM_OBJ_TAG_LEN) == 0) return 1;
    }
    return 0;
}

/* The object in memory that the record `in`, of value `val`, is; or NULL.
 *
 * A record is known by its tag; one without, which an older build wrote, by
 * its number in the file, which is given once -- and both by their class, type
 * and value, which nothing changes: the section is not authenticated, and a
 * token emptied of every object starts its numbers at 1 again, and a number
 * alone could then name another key. A pending object that the login of a
 * process of an older build has taken into the store has lost its tag and may
 * have a new number, and is known by what it holds. */
static fhsm_object_t *rec_match(fhsm_token_t *t, const fhsm_object_t *in,
                                const uint8_t *val) {
    fhsm_object_t *was_pending = NULL;
    const int by_tag = tag_set(in->obj_tag);
    for (uint32_t i = 0; i < t->object_count; ++i) {
        fhsm_object_t *m = &t->objects[i];
        if (m->owner_session != 0) continue;
        if (by_tag && memcmp(m->obj_tag, in->obj_tag, FHSM_OBJ_TAG_LEN) != 0)
            continue;
        const int by_sid = by_tag || (m->sid == in->sid && in->sid != 0);
        const int by_content = obj_pending(m) && !was_pending
            && m->id_len == in->id_len && memcmp(m->id, in->id, in->id_len) == 0
            && memcmp(m->label, in->label, FHSM_OBJ_LABEL_LEN) == 0;
        if (!by_sid && !by_content) continue;
        if (m->class != in->class || m->key_type != in->key_type
            || m->value_len != in->value_len
            || (in->value_len && fhsm_ct_memcmp(m->value, val, in->value_len) != 0))
            continue;
        if (by_sid) return m;
        was_pending = m;
    }
    return was_pending;
}

/* A handle for an object this process has not shown yet: its number in the
 * file when that cannot have been the handle of anything here, else the next
 * free one. `seen` is next_handle as it was before the read: no handle at or
 * above it was ever given out. Below ident_below, the numbers the file had
 * when it was first read, a number is its object's own. */
static uint32_t handle_for(fhsm_token_t *t, uint32_t sid, uint32_t seen) {
    if (sid != 0 && (sid >= seen || sid < t->ident_below) && !handle_taken(t, sid)) {
        if (sid >= t->next_handle) t->next_handle = sid + 1;
        return sid;
    }
    uint32_t h = t->next_handle == 0 ? 1 : t->next_handle;
    while (handle_taken(t, h)) h++;
    t->next_handle = h + 1;
    return h;
}

/* Make objects[] hold the token objects `buf` holds, and no other.
 *
 * An object known here keeps its handle, and its value where it is: another
 * session may be using it. One not known is added, and one that is not in
 * `buf` any more is removed. Session objects are left alone.
 *
 * With `sec_mode`, `buf` is the public section, read without the DEK: it
 * speaks only for the objects a section holds, so the private ones left in
 * memory after a logout stay. It is refused as a whole when it holds anything
 * else. Without it, `buf` is the decrypted store; the pending objects are not
 * in it, and stay: those made here, and those `sec`, the section beside it,
 * still has as pending.
 *
 * With `evict` -- a login, which must be able to load the store -- session
 * objects give up their place when there is no room.
 *
 * Nothing is changed before every record has been read once. */
static fhsm_rv_t reconcile(fhsm_token_t *t, const uint8_t *buf, size_t len,
                           int sec_mode, const uint8_t *sec, size_t sec_len,
                           int evict) {
    rec_iter_t it;
    fhsm_object_t *in = calloc(1, sizeof(*in));
    if (!in) return FHSM_RV_HOST_MEMORY;
    fhsm_rv_t rv = rec_open(&it, buf, len);
    const uint8_t *val = NULL;
    fhsm_object_t *own = NULL;

    for (uint32_t i = 0; i < t->object_count; ++i) t->objects[i].seen = 0;
    while (rv == FHSM_RV_OK && it.i < it.count) {
        rv = rec_next(&it, in, &val, &own);
        if (rv != FHSM_RV_OK) break;
        if (sec_mode && !obj_is_public(in)) { rv = FHSM_RV_FUNCTION_FAILED; break; }
        fhsm_object_t *m = rec_match(t, in, val);
        if (m) m->seen = 1;
    }
    if (rv != FHSM_RV_OK) goto out;

    int removed = 0;
    for (uint32_t i = 0; i < t->object_count; ) {
        const fhsm_object_t *o = &t->objects[i];
        const int stays = o->owner_session != 0 || o->seen
            || (sec_mode ? !obj_is_public(o)
                         : obj_pending(o)
                           || section_has_pending(sec, sec_len, o->obj_tag));
        if (stays) { i++; continue; }
        obj_remove(t, i);
        removed = 1;
    }
    if (removed) t->ident_below = 0;

    const uint32_t seen = t->next_handle;
    if (it.next > t->next_handle) t->next_handle = it.next;
    if (it.next > t->next_sid)    t->next_sid    = it.next;
    if (t->next_handle == 0) t->next_handle = 1;
    if (t->next_sid == 0)    t->next_sid    = 1;

    rec_rewind(&it);
    while (it.i < it.count) {
        rv = rec_next(&it, in, &val, &own);
        if (rv != FHSM_RV_OK) break;
        if (in->sid >= t->next_sid) t->next_sid = in->sid + 1;
        fhsm_object_t *m = rec_match(t, in, val);
        if (m) {
            /* The record's fields, but the handle, and the value in place.
             * The IV counter is not in the record, and must not go back. */
            in->handle       = m->handle;
            in->iv_counter   = m->iv_counter;
            in->value        = m->value;
            in->value_secure = m->value_secure;
            if (!tag_set(in->obj_tag))
                memcpy(in->obj_tag, m->obj_tag, FHSM_OBJ_TAG_LEN);
            *m = *in;
            rv = obj_value_secure(m);
            if (rv != FHSM_RV_OK) break;
            continue;
        }
        if (t->object_count >= FHSM_MAX_OBJECTS) {
            uint32_t k = t->object_count;
            for (uint32_t i = 0; evict && i < t->object_count; ++i) {
                const fhsm_object_t *o = &t->objects[i];
                if (o->owner_session != 0) k = i;
                else if (obj_pending(o) && k == t->object_count) k = i;
            }
            if (k == t->object_count) { rv = FHSM_RV_DEVICE_MEMORY; break; }
            obj_remove(t, k);
        }
        if (own) {
            in->value         = own->value;
            in->value_secure  = own->value_secure;
            own->value        = NULL;
            own->value_len    = 0;
            own->value_secure = 0;
        } else if (in->value_len) {
            rv = obj_alloc_value(in, in->value_len,
                                 (in->flags & FHSM_OBJF_SENSITIVE) != 0);
            if (rv != FHSM_RV_OK) break;
            memcpy(in->value, val, in->value_len);
        }
        in->handle = handle_for(t, in->sid, seen);
        t->objects[t->object_count++] = *in;
    }
out:
    rec_close(&it);
    fhsm_zeroize(in, sizeof(*in));
    free(in);
    return rv;
}

/* The public section within `body`, what follows the header in a token file:
 * its plaintext, in place, or NULL when there is none this build can read. A
 * v4 plaintext was written by 2.6.0 and 2.7.0, a v5 one by 2.8.0 and later;
 * nothing older ever wrote a section. */
static const uint8_t *section_find(const uint8_t *body, size_t n, size_t *len) {
    *len = 0;
    if (n < 8) return NULL;
    size_t off = 0;
    const uint32_t first = get_u32_le(body);
    if (first != FHSM_PUB_MAGIC) {
        if (first == 0 || first > FHSM_OBJ_BLOB_MAX) return NULL;
        off = 16 + (size_t)first + 16;
        if (n < off + 8) return NULL;
    }
    const uint32_t l = get_u32_le(body + off + 4);
    if (get_u32_le(body + off) != FHSM_PUB_MAGIC || l < 12 || l > FHSM_OBJ_BLOB_MAX
        || off + 8 + l != n) return NULL;
    const uint8_t *p = body + off + 8;
    if (get_u32_le(p) != FHSM_OBJ_BLOB_V5_MAGIC
        && get_u32_le(p) != FHSM_OBJ_BLOB_V4_MAGIC) return NULL;
    *len = l;
    return p;
}

/* Did the operator ask for this token's store to be recovered from 32 zero
 * bytes? By its serial number, so that a setting left behind opens no other
 * token to a store anyone could have written. */
static int zero_key_asked(const fhsm_token_t *t) {
    const char *v = getenv("FHSM_RECOVER_ZERO_KEY_STORE");
    return v && *v && strcmp(v, t->serial) == 0;
}

static void zero_key_report(const fhsm_token_t *t, int taken, fhsm_rv_t rv) {
    (void)fhsm_audit_event(FHSM_EV_STORE_ZERO_KEY, -1, -1, t->logged_in, rv,
                           "store", taken ? "recovered" : "refused",
                           "serial", t->serial, FHSM_AUDIT_END);
    if (taken) return;
    fprintf(stderr,
        "[freehsm-c] WARNING : the objects of token %s are encrypted under a\n"
        "  key of 32 zero bytes, and were not loaded. FreeHSM 2.5.0 and earlier\n"
        "  could leave them so after a wrong PIN; anyone able to write the token\n"
        "  file can also have put them there. The file is unchanged. See\n"
        "  docs/AGD_OPE.md, 4.5b, before recovering them.\n",
        t->serial);
}

static void cut_dek_report(const fhsm_token_t *t) {
    (void)fhsm_audit_event(FHSM_EV_STORE_DEK_REPAIRED, -1, -1, t->logged_in,
                           FHSM_RV_OK, "serial", t->serial, FHSM_AUDIT_END);
    fprintf(stderr,
        "[freehsm-c] WARNING : the objects of token %s had been saved under a\n"
        "  damaged key, and were recovered. FreeHSM 2.6.1 to 2.11.0 could do this\n"
        "  after C_UnwrapKey refused a damaged blob. A key of this token can have\n"
        "  been damaged too: check them. See docs/AGD_OPE.md, 4.5c.\n",
        t->serial);
}

/* Decrypt the store in `body` with the DEK and take it into objects[].
 *
 * Up to 2.5.0 a wrong PIN after a logout re-encrypted the blob under a DEK of
 * 32 zero bytes (see dek_live). From 2.5.1 a login read such a store like any
 * other, so that its owner got the objects back -- but anyone can encrypt
 * under 32 zero bytes, so whoever could write the file could put objects in
 * the token. With `login`, such a store is still recognized; it is taken in
 * only if zero_key_asked, and refused, untouched on disk, otherwise.
 *
 * From 2.6.1 to 2.11.0 a refused KWP blob could clear the first 8 bytes of the
 * DEK in memory (see unwrap_plain_cap), and the next change saved the store
 * under what was left. With `login`, that key is tried too, and the login's
 * write puts the store back under the DEK. Nobody is asked: its other 24 bytes
 * are the DEK's, so only a holder of the DEK can have made such a store. */
static fhsm_rv_t store_take(fhsm_token_t *t, const uint8_t *body, size_t n,
                            int login) {
    size_t sec_len = 0;
    const uint8_t *sec = section_find(body, n, &sec_len);
    fhsm_rv_t rv;
    if (n == 0 || (n >= 4 && get_u32_le(body) == FHSM_PUB_MAGIC)) {
        /* No blob: no object, or only ones made without a login (#45). */
        rv = reconcile(t, NULL, 0, 0, sec, sec_len, login);
        if (rv == FHSM_RV_OK) t->have_blob = 0;
        return rv;
    }
    if (n < 32) return FHSM_RV_FUNCTION_FAILED;
    const uint32_t ct_len = get_u32_le(body);
    if (ct_len == 0 || ct_len > FHSM_OBJ_BLOB_MAX || 32 + (size_t)ct_len > n)
        return FHSM_RV_FUNCTION_FAILED;
    const uint8_t *nonce = body + 4, *ct = body + 16;
    uint8_t *pt = malloc(ct_len);
    if (!pt) return FHSM_RV_HOST_MEMORY;
    size_t pt_len = ct_len;
    rv = fhsm_aes_gcm_decrypt(
            FHSM_SLICE(t->dek, DEK_LEN), FHSM_SLICE(nonce, 12),
            FHSM_SLICE(t->serial, strlen(t->serial)),
            FHSM_SLICE(ct, ct_len), ct + ct_len, pt, &pt_len);
    int zero_key = 0, cut_dek = 0;
    if (rv != FHSM_RV_OK && login) {
        uint8_t cut[DEK_LEN] = { 0 };
        memcpy(cut + 8, t->dek + 8, DEK_LEN - 8);
        pt_len = ct_len;
        rv = fhsm_aes_gcm_decrypt(
                FHSM_SLICE(cut, DEK_LEN), FHSM_SLICE(nonce, 12),
                FHSM_SLICE(t->serial, strlen(t->serial)),
                FHSM_SLICE(ct, ct_len), ct + ct_len, pt, &pt_len);
        fhsm_zeroize(cut, sizeof(cut));
        cut_dek = rv == FHSM_RV_OK;
    }
    if (rv != FHSM_RV_OK && login) {
        static const uint8_t zero_dek[DEK_LEN];
        pt_len = ct_len;
        rv = fhsm_aes_gcm_decrypt(
                FHSM_SLICE(zero_dek, DEK_LEN), FHSM_SLICE(nonce, 12),
                FHSM_SLICE(t->serial, strlen(t->serial)),
                FHSM_SLICE(ct, ct_len), ct + ct_len, pt, &pt_len);
        zero_key = rv == FHSM_RV_OK;
        if (zero_key && !zero_key_asked(t)) {
            rv = FHSM_RV_FUNCTION_FAILED;
            zero_key_report(t, 0, rv);
        }
    }
    if (rv == FHSM_RV_OK) rv = reconcile(t, pt, pt_len, 0, sec, sec_len, login);
    if (rv == FHSM_RV_OK && zero_key) {
        /* Nothing says who wrote these: CKA_TRUSTED is the SO's to give
         * again, as for a pending object. */
        for (uint32_t i = 0; i < t->object_count; ++i)
            if (t->objects[i].owner_session == 0)
                t->objects[i].flags &= (uint8_t)~FHSM_OBJF_TRUSTED;
        zero_key_report(t, 1, rv);
    }
    if (rv == FHSM_RV_OK && cut_dek) cut_dek_report(t);
    if (rv == FHSM_RV_OK) {
        t->have_blob = 1;
        memcpy(t->blob_nonce, nonce, sizeof(t->blob_nonce));
    }
    fhsm_zeroize(pt, ct_len);
    free(pt);
    return rv;
}

/* Take in what the file holds now: the header, then the encrypted store when
 * the DEK is live, else the public section.
 *
 * With `login`, the call is a login's and loads the store, whatever was in
 * memory: the view before the login, or the objects kept since a logout,
 * which the section, not authenticated, has been speaking for since.
 *
 * A file that is not there leaves the memory as it is; the next write makes
 * it again. On any other failure the caller must not write. */
static fhsm_rv_t token_sync(fhsm_token_t *t, int login) {
    int fd = open(t->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno != ENOENT) return FHSM_RV_FUNCTION_FAILED;
        return login && !t->objects_loaded ? FHSM_RV_TOKEN_NOT_PRESENT : FHSM_RV_OK;
    }
    fhsm_rv_t rv = FHSM_RV_FUNCTION_FAILED;
    uint8_t *body = NULL;
    uint8_t hdr[FHSM_TOK_FILE_SZ];
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)FHSM_TOK_FILE_SZ
        || pread(fd, hdr, sizeof(hdr), 0) != (ssize_t)sizeof(hdr)
        || memcmp(hdr, FHSM_TOK_MAGIC, 4) != 0
        || get_u32_le(hdr + 4) != FHSM_TOK_VERSION) goto out;
    const size_t n = (size_t)st.st_size - FHSM_TOK_FILE_SZ;
    if (n > 2 * ((size_t)FHSM_OBJ_BLOB_MAX + 32)) goto out;

    if (memcmp(hdr + 72, t->serial, sizeof(t->serial)) != 0) {
        /* Not this token any more. The login in progress, if any, was
         * against the old one. */
        token_replaced(t);
        if (login) goto out;
    }
    /* A login has read the header already, and has just cleared the count of
     * failures in memory. */
    if (!login) header_take(t, hdr);
    t->file_st   = st;
    t->file_seen = 1;

    if (t->dek_live && !login) {
        /* A store that could not be loaded at the login is not looked at
         * again before the next one. */
        if (!t->objects_loaded) { rv = FHSM_RV_OK; goto out; }
        uint8_t bh[16];
        int blob = 0;
        if (n >= sizeof(bh)) {
            if (pread(fd, bh, sizeof(bh), FHSM_TOK_FILE_SZ) != (ssize_t)sizeof(bh)) goto out;
            blob = get_u32_le(bh) != FHSM_PUB_MAGIC;
        }
        if (!t->stale && blob == t->have_blob
            && (!blob || memcmp(bh + 4, t->blob_nonce, sizeof(t->blob_nonce)) == 0)) {
            rv = FHSM_RV_OK;
            goto out;
        }
    }

    if (n > 0) {
        body = malloc(n);
        if (!body) { rv = FHSM_RV_HOST_MEMORY; goto out; }
        if (pread(fd, body, n, FHSM_TOK_FILE_SZ) != (ssize_t)n) goto out;
    }
    if (t->dek_live) {
        rv = store_take(t, body, n, login);
        if (rv == FHSM_RV_OK) {
            t->objects_loaded = 1;
            t->objects_public = 0;
            t->objects_dirty  = 0;
            t->ident_below    = 0;
            t->stale          = 0;
        }
        goto out;
    }

    /* Without the DEK: the public section. A token with no object at all has
     * no blob and no section, and its view is empty: a search before a login
     * finds nothing, correctly. A blob with no section after it was written by
     * a build that predates the section; its public objects are unknown until
     * a login, and the view stays unloaded, so a search answers
     * CKR_USER_NOT_LOGGED_IN as it did there, rather than "none". The login's
     * write adds the section. Anything amiss in a section -- an unknown magic,
     * a length that does not end the file, a record that does not parse, an
     * object that is not public -- is treated the same way: the encrypted
     * blob, which a login reads, is not touched by any of it.
     *
     * The section is not authenticated; before a login there is no key to
     * authenticate it with. Whoever can write the token file could put objects
     * in it -- and could equally replace the whole file with a token of their
     * own, which a caller cannot tell apart before a login either. A login
     * reads the store again, and takes nothing from the section but the
     * pending objects. */
    {
        size_t sec_len = 0;
        const uint8_t *sec = section_find(body, n, &sec_len);
        rv = FHSM_RV_OK;
        if (sec || n == 0) {
            rv = reconcile(t, sec, sec_len, 1, NULL, 0, 0);
            if (rv == FHSM_RV_OK && !t->objects_loaded) t->objects_public = 1;
            if (rv == FHSM_RV_FUNCTION_FAILED) rv = FHSM_RV_OK;
        }
        /* The store itself is read again by the next login in any case. */
        if (rv == FHSM_RV_OK) t->stale = 0;
    }
out:
    free(body);
    close(fd);
    return rv;
}

/* What another process changed, for a call that only reads. A failure leaves
 * the memory as it was, and is the next change's to report. Whether the file
 * is the one last seen is told from its inode, size and times, which could in
 * theory miss a change; a write does not rely on it. */
static void token_refresh(fhsm_token_t *t) {
    struct stat st;
    if (stat(t->path, &st) != 0) return;
    if (t->file_seen && !t->stale
        && st.st_dev == t->file_st.st_dev && st.st_ino == t->file_st.st_ino
        && st.st_size == t->file_st.st_size
        && st.st_mtim.tv_sec == t->file_st.st_mtim.tv_sec
        && st.st_mtim.tv_nsec == t->file_st.st_mtim.tv_nsec) return;
    (void)token_sync(t, 0);
}

/* Is the file there the token this process holds? One that is not there, or
 * is no token, is nobody else's. */
static int file_is_ours(const fhsm_token_t *t) {
    uint8_t hdr[FHSM_TOK_FILE_SZ];
    int fd = open(t->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 1;
    const ssize_t n = read(fd, hdr, sizeof(hdr));
    close(fd);
    return n != (ssize_t)sizeof(hdr) || memcmp(hdr, FHSM_TOK_MAGIC, 4) != 0
        || memcmp(hdr + 72, t->serial, sizeof(t->serial)) == 0;
}

/* Lock the file and read it. On failure neither is held. */
static fhsm_rv_t store_begin(fhsm_token_t *t) {
    fhsm_rv_t rv = file_lock(t);
    if (rv != FHSM_RV_OK) return rv;
    rv = token_sync(t, 0);
    if (rv != FHSM_RV_OK) file_unlock(t);
    return rv;
}

/* Begin a change to the object `handle`: t->mu, and for a token object that
 * may be changed the file too, read again. The caller then looks the handle
 * up -- the object may be gone -- and ends with token_unlock. On failure
 * nothing is held. */
static fhsm_rv_t token_edit_begin(fhsm_token_t *t, uint32_t handle) {
    pthread_mutex_lock(&t->mu);
    for (uint32_t i = 0; i < t->object_count; ++i) {
        const fhsm_object_t *o = &t->objects[i];
        if (o->handle != handle) continue;
        if (o->owner_session != 0 || !obj_may_change(t, o)) break;
        fhsm_rv_t rv = store_begin(t);
        if (rv != FHSM_RV_OK) pthread_mutex_unlock(&t->mu);
        return rv;
    }
    return FHSM_RV_OK;
}

/* After a login's load: the pending objects (FHSM_OBJF3_PENDING), public
 * token objects made before the login, go into the store with their handles;
 * the write that follows encrypts them in the blob. One the blob holds
 * already -- another process logged in since and took it in -- is dropped. */
static void pending_take_all(fhsm_token_t *t) {
    for (uint32_t i = 0; i < t->object_count; ) {
        fhsm_object_t *o = &t->objects[i];
        if (!obj_pending(o)) { i++; continue; }
        if (pending_held(t, o)) { obj_remove(t, i); continue; }
        pending_settle(o);
        if (sid_taken(t, o->sid, o)) o->sid = t->next_sid++;
        t->objects_dirty = 1;
        i++;
    }
}

/* Everything after the header in the file at `path`, as it is: the encrypted
 * blob, which this side of a login cannot read and must not rewrite. No file,
 * or a header with nothing after it, is an empty result. The blob is bounded
 * as store_take bounds it. */
static fhsm_rv_t read_existing_blob(const char *path, uint8_t **out, size_t *out_len) {
    *out = NULL; *out_len = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return FHSM_RV_OK;
    struct stat st;
    if (fstat(fd, &st) < 0) { close(fd); return FHSM_RV_FUNCTION_FAILED; }
    if ((size_t)st.st_size <= FHSM_TOK_FILE_SZ) { close(fd); return FHSM_RV_OK; }
    size_t n = (size_t)st.st_size - FHSM_TOK_FILE_SZ;
    /* The blob with its header and tag, then the public section with its. */
    if (n > 2 * ((size_t)FHSM_OBJ_BLOB_MAX + 32)) { close(fd); return FHSM_RV_FUNCTION_FAILED; }
    uint8_t *b = malloc(n);
    if (!b) { close(fd); return FHSM_RV_HOST_MEMORY; }
    if (pread(fd, b, n, FHSM_TOK_FILE_SZ) != (ssize_t)n) {
        free(b); close(fd); return FHSM_RV_FUNCTION_FAILED;
    }
    close(fd);
    *out = b; *out_len = n;
    return FHSM_RV_OK;
}

/* The public section of the file at `path`: its plaintext, malloc'd, and the
 * offset it starts at. FHSM_RV_OK with *pt NULL when the file has none, or
 * one this build cannot read, or is another token's: a C_InitToken here gave
 * the token a new serial, and the section on disk is the old one's. */
static fhsm_rv_t section_read(const fhsm_token_t *t, uint8_t **pt, size_t *len,
                              size_t *at) {
    *pt = NULL; *len = 0; *at = 0;
    int fd = open(t->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return FHSM_RV_OK;
    char serial[sizeof(t->serial)];
    const int ours = pread(fd, serial, sizeof(serial), 72) == (ssize_t)sizeof(serial)
                     && memcmp(serial, t->serial, sizeof(serial)) == 0;
    close(fd);
    if (!ours) return FHSM_RV_OK;
    uint8_t *body = NULL;
    size_t n = 0;
    fhsm_rv_t rv = read_existing_blob(t->path, &body, &n);
    if (rv != FHSM_RV_OK) return rv;
    const uint8_t *sec = body ? section_find(body, n, len) : NULL;
    if (sec) {
        *pt = malloc(*len);
        if (*pt) {
            memcpy(*pt, sec, *len);
            *at = FHSM_TOK_FILE_SZ + (size_t)(sec - 8 - body);
        } else {
            rv = FHSM_RV_HOST_MEMORY;
        }
    }
    free(body);
    return rv;
}

/* The pending objects of the section `sec` that this process neither holds
 * nor destroyed, into objects[] (#45): another process made them without a
 * login since this one read the file, and the write about to happen rewrites
 * the section -- and the blob, with the DEK -- from memory, which would drop
 * them. With `settle` (the DEK is live) they go into the store at once.
 * *seen is set when the section holds any pending record.
 *
 * Each is checked as the view checks the section: a record that does not
 * parse, or is not fit for the section, is skipped. One whose number another
 * token object has is given a new one: its tag names it, not its number. When
 * there is no room for one, the write is refused rather than lose it. */
static fhsm_rv_t pending_adopt(fhsm_token_t *t, const uint8_t *sec, size_t len,
                               int settle, int *seen) {
    *seen = 0;
    if (!sec || len < 12) return FHSM_RV_OK;
    const uint32_t fixed = get_u32_le(sec) == FHSM_OBJ_BLOB_V5_MAGIC
                               ? FHSM_OBJ_REC_V5_FIXED : FHSM_OBJ_REC_V4_FIXED;
    uint32_t count = get_u32_le(sec + 4);
    if (count > FHSM_MAX_OBJECTS) return FHSM_RV_OK;
    fhsm_object_t *o = NULL;
    size_t off = 12;
    for (uint32_t i = 0; i < count; ++i) {
        if (off + 4 > len) break;
        uint32_t rl = get_u32_le(sec + off); off += 4;
        if (rl < fixed || rl > fixed + FHSM_OBJ_VALUE_MAX || off + rl > len) break;
        const uint8_t *r = sec + off;
        off += rl;
        if (!(r[118] & FHSM_OBJF3_PENDING)) continue;
        *seen = 1;
        if (!o) {
            o = calloc(1, sizeof(*o));
            if (!o) return FHSM_RV_HOST_MEMORY;
        }
        memset(o, 0, sizeof(*o));
        if (parse_record(o, r, rl, fixed) != FHSM_RV_OK || !obj_is_public(o)
            || !obj_pending(o) || pending_held(t, o)) {
            obj_free_value(o);
            continue;
        }
        if (t->object_count >= FHSM_MAX_OBJECTS) {
            /* No room to keep it, and the write would drop it. */
            obj_free_value(o);
            fhsm_zeroize(o, sizeof(*o)); free(o);
            return FHSM_RV_DEVICE_MEMORY;
        }
        if (o->sid == 0 || sid_taken(t, o->sid, o)) o->sid = t->next_sid++;
        if (o->sid >= t->next_sid) t->next_sid = o->sid + 1;
        o->handle = handle_for(t, o->sid, t->next_handle);
        if (settle) pending_settle(o);
        t->objects[t->object_count++] = *o;   /* the value moves with it */
        t->objects_dirty = 1;
    }
    if (o) { fhsm_zeroize(o, sizeof(*o)); free(o); }
    return FHSM_RV_OK;
}

/* The public section a write without the DEK leaves (#45): the records of the
 * section on disk that are not pending, as they are, rewritten as v5; then
 * the pending objects in memory. Without a section on disk, the public
 * objects in memory stand for it: the store left in memory after a logout. */
static fhsm_rv_t section_build(const fhsm_token_t *t, const uint8_t *sec,
                               size_t sec_len, uint8_t **out, size_t *out_len) {
    *out = NULL; *out_len = 0;
    fhsm_object_t *o = calloc(1, sizeof(*o));
    if (!o) return FHSM_RV_HOST_MEMORY;
    uint32_t fixed = 0, count = 0, next_h = t->next_sid;
    if (sec) {
        fixed = get_u32_le(sec) == FHSM_OBJ_BLOB_V5_MAGIC
                    ? FHSM_OBJ_REC_V5_FIXED : FHSM_OBJ_REC_V4_FIXED;
        count = get_u32_le(sec + 4);
        if (count > FHSM_MAX_OBJECTS) count = 0;
        if (get_u32_le(sec + 8) > next_h) next_h = get_u32_le(sec + 8);
    }
    /* Two passes over the same records: the size, then the bytes. */
    size_t need = 12;
    uint8_t *buf = NULL;
    uint32_t written = 0;
    for (int pass = 0; pass < 2; ++pass) {
        size_t w = 12;
        written = 0;
        size_t off = 12;
        for (uint32_t i = 0; sec && i < count; ++i) {
            if (off + 4 > sec_len) break;
            uint32_t rl = get_u32_le(sec + off); off += 4;
            if (rl < fixed || rl > fixed + FHSM_OBJ_VALUE_MAX || off + rl > sec_len) break;
            const uint8_t *r = sec + off;
            off += rl;
            if (r[118] & FHSM_OBJF3_PENDING) continue;
            memset(o, 0, sizeof(*o));
            if (parse_record(o, r, rl, fixed) != FHSM_RV_OK || !obj_is_public(o)) {
                obj_free_value(o);
                continue;
            }
            if (pass == 0) w += 4 + FHSM_OBJ_REC_V5_FIXED + o->value_len;
            else           w += serialize_record(o, buf + w);
            written++;
            obj_free_value(o);
        }
        for (uint32_t i = 0; i < t->object_count; ++i) {
            const fhsm_object_t *m = &t->objects[i];
            if (!sec ? !obj_is_public(m) : !obj_pending(m)) continue;
            if (pass == 0) w += 4 + FHSM_OBJ_REC_V5_FIXED + m->value_len;
            else           w += serialize_record(m, buf + w);
            written++;
        }
        if (pass == 0) {
            need = w;
            buf = malloc(8 + need);
            if (!buf) { fhsm_zeroize(o, sizeof(*o)); free(o); return FHSM_RV_HOST_MEMORY; }
            buf += 8;
        }
    }
    put_u32_le(buf + 0, FHSM_OBJ_BLOB_V5_MAGIC);
    put_u32_le(buf + 4, written);
    put_u32_le(buf + 8, next_h);
    buf -= 8;
    put_u32_le(buf, FHSM_PUB_MAGIC);
    put_u32_le(buf + 4, (uint32_t)need);
    fhsm_zeroize(o, sizeof(*o));
    free(o);
    *out = buf;
    *out_len = 8 + need;
    return FHSM_RV_OK;
}

/* Write the token to its file. With `header_only`, only the header is this
 * process's: a PIN, a failure counter; what follows it in the file is copied
 * as it is. The caller holds the file lock and has read the file under it
 * (store_begin), so nothing written here undoes another process's write. */
static fhsm_rv_t write_file(fhsm_token_t *t, int header_only) {
    if (t->lock_fd < 0) return FHSM_RV_FUNCTION_FAILED;
    /* A file that has gone is made again whole. */
    if (header_only && access(t->path, F_OK) != 0) header_only = 0;

    /* Build the on-disk image in memory : 317-byte header + optional
     * AES-256-GCM-encrypted objects blob. We then write the whole thing
     * to <path>.tmp and rename. This preserves single-rename atomicity
     * even when the objects section is appended. */

    uint8_t hdr[FHSM_TOK_FILE_SZ];
    memset(hdr, 0, sizeof(hdr));
    memcpy(hdr + 0, FHSM_TOK_MAGIC, 4);
    put_u32_le(hdr + 4, FHSM_TOK_VERSION);
    memcpy(hdr + 8,  t->label,  sizeof(t->label));
    memcpy(hdr + 72, t->serial, sizeof(t->serial));
    put_u32_le(hdr + 136, t->pbkdf2_iter);
    memcpy(hdr + 140, t->salt_so,         16);
    memcpy(hdr + 156, t->so_wrap_nonce,   12);
    memcpy(hdr + 168, t->so_wrap_ct,      48);
    memcpy(hdr + 216, t->salt_user,       16);
    memcpy(hdr + 232, t->user_wrap_nonce, 12);
    memcpy(hdr + 244, t->user_wrap_ct,    48);
    hdr[292] = (uint8_t)(t->user_initialized ? 1 : 0);
    put_u32_le(hdr + 293, t->failed_so);
    put_u32_le(hdr + 297, t->failed_user);
    /* Offsets 301 and 309 are written as zero and ignored on load. They used
     * to carry the throttle deadlines, which live in the CLOCK_MONOTONIC
     * domain -- chosen so that `date -s` cannot bypass the throttle, and
     * correct for that. But CLOCK_MONOTONIC restarts at boot while the file
     * does not, so a deadline written after 30 days of uptime was still 30
     * days in the future when read on the next boot: a 500 ms throttle became
     * a month-long refusal of the correct PIN, reported as PIN_THROTTLED with
     * nothing to explain it.
     *
     * The deadline is not independent state -- it is a function of the failure
     * count, which IS persisted. So it is derived on load instead of stored,
     * and cannot disagree with its source. */
    put_u64_le(hdr + 301, 0);
    put_u64_le(hdr + 309, 0);

    /* The objects blob. With the DEK live and the objects loaded, the store
     * in memory is the store, and it is encrypted afresh -- or omitted when
     * it is empty, which is how fhsm_token_init and fhsm_token_reinit start
     * a token with none.
     *
     * Without them -- before the first login, after a logout, after a wrong
     * PIN -- this write is only carrying the header (a failure counter, as a
     * rule), and the blob on disk is copied across byte for byte. It used to
     * be dropped here on the theory that only a reinit got this far without
     * a DEK; a wrong PIN in a fresh process got this far too, and emptied the
     * token. */
    uint8_t *blob_ct = NULL;
    uint32_t blob_ct_len = 0;
    uint8_t  blob_nonce[12];
    uint8_t  blob_tag[16];
    uint8_t *kept = NULL;
    size_t   kept_len = 0;
    uint8_t *pub = NULL;      /* the public section, header included */
    size_t   pub_len = 0;
    const int store = !header_only && t->dek_live && t->objects_loaded;
    /* The pending objects other processes wrote to the section since this
     * one read it (#45), before this write replaces it. Only where objects[]
     * holds the store or the view: a token whose view could not be read makes
     * no pending object, and its write copies the file as it is. */
    uint8_t *sec = NULL;
    size_t   sec_len = 0, sec_at = 0;
    int      sec_pending = 0;
    if (!header_only && (t->objects_loaded || t->objects_public)) {
        fhsm_rv_t sr = section_read(t, &sec, &sec_len, &sec_at);
        if (sr == FHSM_RV_OK)
            sr = pending_adopt(t, sec, sec_len, store, &sec_pending);
        if (sr != FHSM_RV_OK) { free(sec); return sr; }
    }
    if (store) {
        for (uint32_t i = 0; i < t->object_count; ++i)
            if (obj_pending(&t->objects[i])) pending_settle(&t->objects[i]);
        free(sec); sec = NULL;
    }
    if (!store) {
        /* The blob and the public section after it, both as they are. */
        fhsm_rv_t kr = read_existing_blob(t->path, &kept, &kept_len);
        if (kr != FHSM_RV_OK) { free(sec); return kr; }
        /* With a pending object to write or to drop, the section is written
         * afresh after the blob, which is kept as it is: up to the section
         * read, or by its own length when no section could be read. */
        if (!header_only && (has_pending(t) || sec_pending)) {
            if (sec) {
                kept_len = sec_at - FHSM_TOK_FILE_SZ;
            } else if (kept_len >= 4) {
                uint32_t first = get_u32_le(kept);
                if (first == FHSM_PUB_MAGIC)
                    kept_len = 0;
                else if (first != 0 && first <= FHSM_OBJ_BLOB_MAX
                         && 32 + (size_t)first <= kept_len)
                    kept_len = 32 + (size_t)first;
            }
            kr = section_build(t, sec, sec_len, &pub, &pub_len);
            if (kr != FHSM_RV_OK) { free(sec); free(kept); return kr; }
        }
        free(sec); sec = NULL;
    } else if (t->object_count > 0) {
        size_t pt_sz = serialized_size(t, 0);
        uint8_t *pt = malloc(pt_sz);
        if (!pt) return FHSM_RV_HOST_MEMORY;
        serialize_objects(t, pt, 0);
        /* The public section, from the same store, in the same write --
         * also when it holds no object, so that a reader can tell "no public
         * object" from "written by a build without the section". */
        size_t pub_sz = serialized_size(t, 1);
        {
            pub = malloc(8 + pub_sz);
            if (!pub) { fhsm_zeroize(pt, pt_sz); free(pt); return FHSM_RV_HOST_MEMORY; }
            put_u32_le(pub, FHSM_PUB_MAGIC);
            put_u32_le(pub + 4, (uint32_t)pub_sz);
            serialize_objects(t, pub + 8, 1);
            pub_len = 8 + pub_sz;
        }
        /* A nonce the RNG did not fill would be reused under the DEK. */
        fhsm_rv_t nrv = fhsm_rng_bytes(blob_nonce, sizeof(blob_nonce));
        if (nrv != FHSM_RV_OK) {
            fhsm_zeroize(pt, pt_sz); free(pt); free(pub); return nrv;
        }
        blob_ct = malloc(pt_sz);
        if (!blob_ct) { fhsm_zeroize(pt, pt_sz); free(pt); free(pub); return FHSM_RV_HOST_MEMORY; }
        size_t ct_sz = pt_sz;
        fhsm_rv_t rv = fhsm_aes_gcm_encrypt(
                FHSM_SLICE(t->dek, DEK_LEN),
                FHSM_SLICE(blob_nonce, sizeof(blob_nonce)),
                FHSM_SLICE(t->serial, strlen(t->serial)),
                FHSM_SLICE(pt, pt_sz),
                blob_ct, &ct_sz, blob_tag);
        fhsm_zeroize(pt, pt_sz); free(pt);
        if (rv != FHSM_RV_OK) { free(blob_ct); free(pub); return rv; }
        blob_ct_len = (uint32_t)ct_sz;
    }

    free(sec);
    char tmp[600]; snprintf(tmp, sizeof(tmp), "%s.tmp", t->path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) { free(blob_ct); free(kept); free(pub); return FHSM_RV_FUNCTION_FAILED; }

    int ok = write(fd, hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr);
    if (ok && kept_len > 0)
        ok = write(fd, kept, kept_len) == (ssize_t)kept_len;
    if (ok && blob_ct_len > 0) {
        uint8_t blob_hdr[16];
        put_u32_le(blob_hdr, blob_ct_len);
        memcpy(blob_hdr + 4, blob_nonce, 12);
        ok = write(fd, blob_hdr, sizeof(blob_hdr)) == (ssize_t)sizeof(blob_hdr)
          && write(fd, blob_ct, blob_ct_len)        == (ssize_t)blob_ct_len
          && write(fd, blob_tag, sizeof(blob_tag))  == (ssize_t)sizeof(blob_tag);
    }
    if (ok && pub_len > 0)
        ok = write(fd, pub, pub_len) == (ssize_t)pub_len;
    free(kept); free(blob_ct); free(pub);
    if (!ok) {
        close(fd); unlink(tmp);
        return FHSM_RV_FUNCTION_FAILED;
    }
    fsync(fd); close(fd);
    if (rename(tmp, t->path) != 0) { unlink(tmp); return FHSM_RV_FUNCTION_FAILED; }
    if (store) {
        t->have_blob = blob_ct_len > 0;
        if (t->have_blob) memcpy(t->blob_nonce, blob_nonce, sizeof(t->blob_nonce));
    }
    t->file_seen    = stat(t->path, &t->file_st) == 0;
    t->fail_unsaved = 0;
    return FHSM_RV_OK;
}

/* A change that could not be written is in memory and not in the file. It is
 * undone by the next read, which takes the file's word (token_sync). */
static fhsm_rv_t write_atomic(fhsm_token_t *t) {
    fhsm_rv_t rv = write_file(t, 0);
    if (rv != FHSM_RV_OK) t->stale = 1;
    return rv;
}
static fhsm_rv_t write_header(fhsm_token_t *t) {
    return write_file(t, 1);
}

/* ---------------------------------------------------------------------------
 * Public API
 * ----------------------------------------------------------------------- */
fhsm_rv_t fhsm_token_init(const char *path, const char *so_pin,
                           const char *label, fhsm_token_t **out) {
    if (!path || !so_pin || !label || !out) return FHSM_RV_ARGUMENTS_BAD;
    /* The bound C_GetTokenInfo advertises and every other PIN path applies.
     * This one asked for 8 and answered CKR_PIN_INCORRECT, so the first
     * C_InitToken of a slot refused an SO PIN of 4 to 7 bytes that
     * ulMinPinLen allowed and a re-initialisation accepted. */
    if (strlen(so_pin) < FHSM_PIN_MIN_LEN || strlen(so_pin) > FHSM_PIN_MAX_LEN)
        return FHSM_RV_PIN_LEN_RANGE;

    fhsm_token_t *t = calloc(1, sizeof(*t));
    if (!t) return FHSM_RV_HOST_MEMORY;
    t->lock_fd = -1;
    pthread_mutex_init(&t->mu, NULL);

    snprintf(t->path,   sizeof(t->path),   "%s", path);
    snprintf(t->label,  sizeof(t->label),  "%s", label);

    /* Every draw below is checked. They were not: after an RNG alarm, or
     * with the module already in its error state, fhsm_rng_bytes leaves the
     * buffer as it was, and a token was written whose DEK was all zeros,
     * wrapped under a zero nonce with a zero salt. */
    fhsm_rv_t rv;

    /* Serial = "FHSM-" + 16 hex chars of RNG. Stable across reloads. */
    uint8_t s[8];
    rv = fhsm_rng_bytes(s, 8);
    if (rv != FHSM_RV_OK) goto err;
    snprintf(t->serial, sizeof(t->serial),
              "FHSM-%02x%02x%02x%02x%02x%02x%02x%02x",
              s[0],s[1],s[2],s[3],s[4],s[5],s[6],s[7]);

    /* Salt + PBKDF2 params. */
    rv = fhsm_rng_bytes(t->salt_so, sizeof(t->salt_so));
    if (rv == FHSM_RV_OK) rv = fhsm_rng_bytes(t->salt_user, sizeof(t->salt_user));
    if (rv != FHSM_RV_OK) goto err;
    t->pbkdf2_iter = 200000;

    /* DEK is generated by the FIPS DRBG and parked in the secure heap. */
    t->dek = fhsm_secure_zalloc(DEK_LEN);
    if (!t->dek) { rv = FHSM_RV_HOST_MEMORY; goto err; }
    rv = fhsm_rng_bytes(t->dek, DEK_LEN);
    if (rv != FHSM_RV_OK) goto err;
    t->dek_live = 1;
    /* A new token has a store, and it is empty: loaded, not unknown. The
     * first write then replaces whatever an earlier file at this path held
     * rather than carrying its blob over. */
    t->objects_loaded = 1;
    t->next_handle    = 1;
    t->next_sid       = 1;

    /* Wrap the DEK under the SO PIN. */
    uint8_t kek[32];
    rv = fhsm_pbkdf2(FHSM_HASH_SHA256,
                      FHSM_SLICE(so_pin, strlen(so_pin)),
                      FHSM_SLICE(t->salt_so, sizeof(t->salt_so)),
                      t->pbkdf2_iter, kek, sizeof(kek));
    if (rv != FHSM_RV_OK) goto err;

    rv = fhsm_rng_bytes(t->so_wrap_nonce, sizeof(t->so_wrap_nonce));
    if (rv != FHSM_RV_OK) { fhsm_zeroize(kek, sizeof(kek)); goto err; }
    size_t ct_len = sizeof(t->so_wrap_ct) - 16;
    rv = fhsm_aes_gcm_encrypt(
            FHSM_SLICE(kek, sizeof(kek)),
            FHSM_SLICE(t->so_wrap_nonce, sizeof(t->so_wrap_nonce)),
            FHSM_SLICE(t->serial, strlen(t->serial)),
            FHSM_SLICE(t->dek, DEK_LEN),
            t->so_wrap_ct, &ct_len,
            t->so_wrap_ct + DEK_LEN);
    fhsm_zeroize(kek, sizeof(kek));
    if (rv != FHSM_RV_OK) goto err;

    t->user_initialized = 0;
    t->logged_in = FHSM_ROLE_NONE;

    /* ---- Optional TPM 2.0 sealing companion --------------------
     * If the operator requested TPM sealing (FHSM_TPM_SEALING=1),
     * seal the DEK to the TPM and write {path}.tpm. We fail HARD
     * if the env flag is set but no TPM is reachable, so a config
     * mistake is loud rather than silently degraded. */
    if (fhsm_token_tpm_required()) {
        rv = fhsm_token_tpm_seal(t->path, t->dek);
        if (rv != FHSM_RV_OK) {
            (void)fhsm_audit_event(FHSM_EV_SEAL_FAILURE, -1, -1,
                                    FHSM_ROLE_SO, rv, "tpm-seal-init", FHSM_AUDIT_END);
            goto err;
        }
        (void)fhsm_audit_event(FHSM_EV_SEAL_SUCCESS, -1, -1,
                                FHSM_ROLE_SO, FHSM_RV_OK,
                                "tpm-seal-init", FHSM_AUDIT_END);
    }

    rv = file_lock(t);
    if (rv == FHSM_RV_OK) rv = write_atomic(t);
    file_unlock(t);
    if (rv != FHSM_RV_OK) { rv = FHSM_RV_FUNCTION_FAILED; goto err; }

    *out = t;
    (void)fhsm_audit_event(FHSM_EV_TOKEN_INIT, -1, -1, FHSM_ROLE_SO,
                            FHSM_RV_OK, "label", t->label, FHSM_AUDIT_END);
    return FHSM_RV_OK;

err:
    if (t->dek) fhsm_secure_free(t->dek);
    pthread_mutex_destroy(&t->mu);
    free(t);
    return rv;
}

/* The rest of the API (load, login with throttle, set_pin with rotation,
 * close, ...) follows the same pattern. They are stubbed here so the
 * file compiles standalone; the full set is implemented in the production
 * tree against the test fixtures in tests/test_token.c. */

fhsm_rv_t fhsm_token_load(const char *path, fhsm_token_t **out) {
    if (!path || !out) return FHSM_RV_ARGUMENTS_BAD;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return FHSM_RV_TOKEN_NOT_PRESENT;

    uint8_t buf[FHSM_TOK_FILE_SZ];
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n != (ssize_t)sizeof(buf)) return FHSM_RV_FUNCTION_FAILED;
    if (memcmp(buf, FHSM_TOK_MAGIC, 4) != 0) return FHSM_RV_FUNCTION_FAILED;
    if (get_u32_le(buf + 4) != FHSM_TOK_VERSION) return FHSM_RV_FUNCTION_FAILED;

    fhsm_token_t *t = calloc(1, sizeof(*t));
    if (!t) return FHSM_RV_HOST_MEMORY;
    t->lock_fd = -1;
    pthread_mutex_init(&t->mu, NULL);

    snprintf(t->path, sizeof(t->path), "%s", path);
    header_take(t, buf);

    /* Live DEK buffer is allocated lazily at login. */
    t->dek = NULL;
    t->logged_in = FHSM_ROLE_NONE;
    /* The public objects, readable before a login. */
    (void)token_sync(t, 0);
    t->ident_below = t->next_handle;
    *out = t;
    return FHSM_RV_OK;
}

void fhsm_token_close(fhsm_token_t *t) {
    if (!t) return;
    objects_free_all(t);                 /* free heap object values (#125) */
    /* Closed, not unlocked: the descriptor may be a parent's, whose lock a
     * forked child must not release. */
    if (t->lock_fd >= 0) close(t->lock_fd);
    if (t->dek) { fhsm_secure_free(t->dek); t->dek = NULL; }
    pthread_mutex_destroy(&t->mu);
    fhsm_zeroize(t, sizeof(*t));
    free(t);
}

fhsm_rv_t fhsm_token_login(fhsm_token_t *t, fhsm_role_t role,
                            const char *pin, size_t pin_len) {
    if (!t || !pin) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
again:

    /* Already authenticated as this role : a re-login is not a
     * brute-force attempt, so return CKR_USER_ALREADY_LOGGED_IN before
     * the throttle check (#125 : the throttle otherwise bled into valid
     * re-logins and returned a vendor code the harness rejected). */
    if (t->logged_in == role) {
        pthread_mutex_unlock(&t->mu);
        return FHSM_RV_USER_ALREADY_LOGGED_IN;
    }
    /* The other role holds the token : CKR_USER_ANOTHER_ALREADY_LOGGED_IN
     * (PKCS#11 v3.2, C_Login), decided before the PIN is looked at. Nothing refused this
     * before. With the right PIN, an SO login on a token a USER held took the
     * token over, and the USER's sessions carried on under the SO role ; with
     * a wrong one it spent an SO attempt on a call that should never have
     * reached the PIN. And while an SO throttle was running the caller got
     * PIN_THROTTLED, a vendor code, which is how pkcs11-check saw it
     * (test_so_login_while_user_logged_in, 2026-09-29). */
    if (t->logged_in != FHSM_ROLE_NONE) {
        pthread_mutex_unlock(&t->mu);
        return FHSM_RV_USER_ANOTHER_ALREADY_LOGGED_IN;
    }

    /* What the other processes wrote: the failures they counted, a PIN they
     * changed. Under the file lock, held to the write below, so that attempts
     * made in several processes are counted one by one. Where the lock cannot
     * be had -- a token directory this process may only read -- the login goes
     * on as it always has there, and its write fails. */
    (void)file_lock(t);
    {
        fhsm_rv_t sr = token_sync(t, 0);
        if (sr != FHSM_RV_OK) { token_unlock(t); return sr; }
    }

    /* Throttle check BEFORE PBKDF2 to defeat timing side-channels. */
    uint64_t now = now_ms();
    uint64_t *until = (role == FHSM_ROLE_SO) ? &t->throttle_so_until_ms
                                              : &t->throttle_user_until_ms;
    uint32_t *fails = (role == FHSM_ROLE_SO) ? &t->failed_so : &t->failed_user;
    if (*fails >= FHSM_PIN_MAX_FAILED) {
        token_unlock(t);
        return FHSM_RV_PIN_LOCKED;
    }
    if (now < *until) {
        throttle_sleep(t, *until - now);   /* then look again from the top */
        goto again;
    }
    if (role == FHSM_ROLE_USER && !t->user_initialized) {
        token_unlock(t);
        return FHSM_RV_USER_NOT_LOGGED_IN;   /* CKR_USER_PIN_NOT_INITIALIZED
                                                maps to this nearest value */
    }

    /* Pick the wrap fields appropriate to the role. */
    const uint8_t *salt  = (role == FHSM_ROLE_SO) ? t->salt_so         : t->salt_user;
    const uint8_t *nonce = (role == FHSM_ROLE_SO) ? t->so_wrap_nonce   : t->user_wrap_nonce;
    const uint8_t *ct    = (role == FHSM_ROLE_SO) ? t->so_wrap_ct      : t->user_wrap_ct;

    /* PBKDF2-HMAC-SHA-256 (200000 iter) over the PIN. */
    uint8_t kek[32];
    fhsm_rv_t rv = fhsm_pbkdf2(FHSM_HASH_SHA256,
                                FHSM_SLICE(pin, pin_len),
                                FHSM_SLICE(salt, 16),
                                t->pbkdf2_iter, kek, sizeof(kek));
    if (rv != FHSM_RV_OK) {
        token_unlock(t);
        return rv;
    }

    /* AES-256-GCM decrypt of the wrap (32 bytes CT + 16 bytes tag).
     * AAD = serial number (identical to wrap time). */
    if (!t->dek) {
        t->dek = fhsm_secure_zalloc(DEK_LEN);
        if (!t->dek) {
            fhsm_zeroize(kek, sizeof(kek));
            token_unlock(t);
            return FHSM_RV_HOST_MEMORY;
        }
    }
    size_t pt_len = DEK_LEN;
    fhsm_rv_t dec_rv = fhsm_aes_gcm_decrypt(
            FHSM_SLICE(kek, sizeof(kek)),
            FHSM_SLICE(nonce, 12),
            FHSM_SLICE(t->serial, strlen(t->serial)),
            FHSM_SLICE(ct, 32),
            ct + 32,                /* tag */
            t->dek, &pt_len);
    fhsm_zeroize(kek, sizeof(kek));

    if (dec_rv == FHSM_RV_OK && pt_len == DEK_LEN) {
        /* ---- Optional TPM 2.0 cross-check ------------------------
         * If a {path}.tpm companion file exists, unseal it and verify
         * that the TPM-sealed DEK matches the PBKDF2-unwrapped one.
         * A failure here refuses the login but never touches the PIN
         * failure counter --- see the long comment below for why the
         * previous behaviour was a denial of service (#109). */
        if (fhsm_token_tpm_blob_exists(t->path)) {
            uint8_t tpm_dek[32];
            fhsm_rv_t tpm_rv = fhsm_token_tpm_unseal(t->path, tpm_dek);
            int matched = (tpm_rv == FHSM_RV_OK) &&
                           fhsm_token_tpm_dek_match(t->dek, tpm_dek);
            fhsm_zeroize(tpm_dek, sizeof(tpm_dek));
            if (!matched) {
                /* This used to bump the PIN failure counter, on the theory
                 * that reporting CKR_PIN_INCORRECT stopped an attacker from
                 * probing whether the TPM was online. That theory does not
                 * survive looking at where we are: dec_rv == FHSM_RV_OK and
                 * pt_len == DEK_LEN mean the GCM tag over the wrapped DEK
                 * already verified, so the caller has *proved* they know the
                 * PIN before reaching this branch. An attacker who does not
                 * know the PIN never gets here and therefore never learns
                 * anything about the TPM either way. Nothing was being
                 * concealed.
                 *
                 * What it did cost was a denial of service, and not a
                 * hypothetical one. The seal is bound to PCR 0-7, which cover
                 * firmware and boot components. A BIOS update, a kernel
                 * upgrade, a Secure Boot key rotation -- any of these moves a
                 * PCR and makes every subsequent unseal fail. The legitimate
                 * operator, holding the correct PIN, would then have burned
                 * one attempt per login until the counter hit
                 * FHSM_PIN_MAX_FAILED and the token locked permanently. A
                 * routine firmware update would have destroyed the token.
                 *
                 * So: refuse the login, leave the counter alone. Neither
                 * incremented (no DoS) nor reset (the login did not succeed).
                 * The two causes are reported distinctly because they call for
                 * different operator responses -- one is a TPM/PCR problem to
                 * investigate, the other is evidence the store and the sealed
                 * blob disagree, i.e. tampering. */
                fhsm_zeroize(t->dek, DEK_LEN);
                t->dek_live = 0;
                token_unlock(t);
                if (tpm_rv != FHSM_RV_OK) {
                    /* Could not unseal at all: TPM absent, blob corrupt, or
                     * PCRs have moved since sealing. Not the operator's
                     * fault, and recoverable without losing the token. */
                    (void)fhsm_audit_event(FHSM_EV_UNSEAL_FAILURE, -1, -1,
                                            role, tpm_rv,
                                            "tpm-unseal-failed", FHSM_AUDIT_END);
                    return FHSM_RV_DEVICE_ERROR;
                }
                /* Unsealed cleanly but the DEK does not match the one the
                 * store just unwrapped. The two are supposed to be the same
                 * key. Someone substituted a store file, or a sealed blob. */
                (void)fhsm_audit_event(FHSM_EV_UNSEAL_FAILURE, -1, -1,
                                        role, FHSM_RV_DEVICE_ERROR,
                                        "tpm-dek-mismatch", FHSM_AUDIT_END);
                return FHSM_RV_DEVICE_ERROR;
            }
            (void)fhsm_audit_event(FHSM_EV_UNSEAL_SUCCESS, -1, -1, role,
                                    FHSM_RV_OK, "tpm-check-login", FHSM_AUDIT_END);
        } else if (fhsm_token_tpm_required()) {
            /* TPM required by config but no companion file exists for
             * this token. Refuse login --- the operator must re-init
             * the token under TPM sealing. */
            (void)fhsm_audit_event(FHSM_EV_UNSEAL_FAILURE, -1, -1, role,
                                    FHSM_RV_TPM_UNAVAILABLE,
                                    "tpm-required-but-missing", FHSM_AUDIT_END);
            fhsm_zeroize(t->dek, DEK_LEN);
            t->dek_live = 0;
            token_unlock(t);
            /* Configuration problem, not an authentication problem -- and
             * likewise it does not touch the PIN counter. */
            return FHSM_RV_DEVICE_ERROR;
        }
        *fails = 0;
        *until = 0;
        t->logged_in = role;
        t->dek_live  = 1;
        /* Decrypt and parse the objects blob (if any), at every login: see
         * token_sync. On failure we keep an empty store rather than failing
         * login. */
        if (token_sync(t, 1) == FHSM_RV_OK) {
            pending_take_all(t);
        } else if (!t->dek_live) {
            /* Re-initialized by another process since the PIN was checked,
             * which only a login without the lock can see. */
            token_unlock(t);
            return FHSM_RV_FUNCTION_FAILED;
        } else {
            for (uint32_t i = 0; i < t->object_count; )
                if (t->objects[i].owner_session == 0 && !obj_pending(&t->objects[i]))
                    obj_remove(t, i);
                else i++;
            t->objects_loaded = 0;
            t->objects_public = 0;
        }
        /* Persist the reset failure counter, and the pending objects in the
         * store. The counter alone if the store cannot be written. */
        if (write_atomic(t) != FHSM_RV_OK) (void)write_header(t);
        token_unlock(t);
        return FHSM_RV_OK;
    }

    /* Wrong PIN : zero out partial DEK, bump counter, throttle. The write
     * below carries the counter and leaves the store as it is on disk. */
    fhsm_zeroize(t->dek, DEK_LEN);
    t->dek_live = 0;
    (*fails)++;
    *until = now + throttle_delay_ms(*fails);
    if (write_header(t) != FHSM_RV_OK) t->fail_unsaved = 1;
    token_unlock(t);
    return (*fails >= FHSM_PIN_MAX_FAILED) ? FHSM_RV_PIN_LOCKED
                                              : FHSM_RV_PIN_INCORRECT;
}

/* Verify a PIN without changing the login state. C_Login(CKU_CONTEXT_SPECIFIC)
 * needs exactly this and fhsm_token_login() cannot provide it: its first act,
 * when the requested role is already the current one, is to return
 * FHSM_RV_USER_ALREADY_LOGGED_IN -- deliberately, so that a re-login is not
 * counted as a brute-force attempt -- and it returns it *before* the PIN is
 * looked at. Re-authenticating through that path would have accepted any PIN
 * at all, which is the failure mode the re-authentication exists to prevent.
 *
 * What is verified is knowledge of the PIN: the wrapped DEK is unwrapped into
 * a scratch buffer and the GCM tag either verifies or it does not. The live
 * DEK is not touched, t->logged_in is not touched, and the scratch is
 * cleansed on both paths.
 *
 * The counters ARE touched, on purpose: a wrong PIN here is a wrong PIN, and
 * an attacker with a session handle should not get an unthrottled oracle by
 * asking for re-authentication instead of authentication.
 *
 * No TPM cross-check. That check binds *unsealing the token* to the platform
 * and has already run at C_Login(CKU_USER); repeating it here would let a PCR
 * that moved mid-session fail an operation on a token that is legitimately
 * open, and buy nothing -- the caller reaching this point has already proved
 * PIN knowledge, which is all §5.6 asks of them. */
/* The salt, nonce and wrapped DEK of a role: what a PIN opens. C_SetPIN
 * keeps the one it verified the old PIN against, to install the new PIN only
 * over that one (#46). */
#define WRAP_SNAP_LEN (16 + 12 + DEK_LEN + 16)

static void wrap_snapshot(const fhsm_token_t *t, fhsm_role_t role, uint8_t *out) {
    memcpy(out,      (role == FHSM_ROLE_SO) ? t->salt_so       : t->salt_user,       16);
    memcpy(out + 16, (role == FHSM_ROLE_SO) ? t->so_wrap_nonce : t->user_wrap_nonce, 12);
    memcpy(out + 28, (role == FHSM_ROLE_SO) ? t->so_wrap_ct    : t->user_wrap_ct,    DEK_LEN + 16);
}

/* The body of fhsm_token_verify_pin. When `dek_out` is not NULL and the PIN
 * verifies, the unwrapped DEK is copied there (DEK_LEN bytes, the caller's
 * secure memory) -- what C_SetPIN needs to wrap it again under the new PIN
 * when nobody is logged in and the live DEK is gone. When `wrap_out` is not
 * NULL, the wrap the PIN opened is copied there (WRAP_SNAP_LEN bytes), read
 * under the same hold of t->mu as the check. */
static fhsm_rv_t token_verify_pin_dek(fhsm_token_t *t, fhsm_role_t role,
                                      const char *pin, size_t pin_len,
                                      uint8_t *dek_out, uint8_t *wrap_out) {
    if (!t || !pin) return FHSM_RV_ARGUMENTS_BAD;
    if (role != FHSM_ROLE_SO && role != FHSM_ROLE_USER)
        return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
again: ;   /* a label must precede a statement, not the declaration below */

    /* The file, locked and read again, as in fhsm_token_login. */
    (void)file_lock(t);
    {
        fhsm_rv_t sr = token_sync(t, 0);
        if (sr != FHSM_RV_OK) { token_unlock(t); return sr; }
    }

    /* Throttle before PBKDF2, as in fhsm_token_login; waited out, as there. */
    uint64_t now = now_ms();
    uint64_t *until = (role == FHSM_ROLE_SO) ? &t->throttle_so_until_ms
                                              : &t->throttle_user_until_ms;
    uint32_t *fails = (role == FHSM_ROLE_SO) ? &t->failed_so : &t->failed_user;
    if (*fails >= FHSM_PIN_MAX_FAILED) {
        token_unlock(t);
        return FHSM_RV_PIN_LOCKED;
    }
    if (now < *until) {
        throttle_sleep(t, *until - now);
        goto again;
    }
    if (role == FHSM_ROLE_USER && !t->user_initialized) {
        token_unlock(t);
        return FHSM_RV_USER_NOT_LOGGED_IN;
    }

    const uint8_t *salt  = (role == FHSM_ROLE_SO) ? t->salt_so       : t->salt_user;
    const uint8_t *nonce = (role == FHSM_ROLE_SO) ? t->so_wrap_nonce : t->user_wrap_nonce;
    const uint8_t *ct    = (role == FHSM_ROLE_SO) ? t->so_wrap_ct    : t->user_wrap_ct;

    uint8_t kek[32];
    fhsm_rv_t rv = fhsm_pbkdf2(FHSM_HASH_SHA256,
                                FHSM_SLICE(pin, pin_len),
                                FHSM_SLICE(salt, 16),
                                t->pbkdf2_iter, kek, sizeof(kek));
    if (rv != FHSM_RV_OK) {
        token_unlock(t);
        return rv;
    }

    uint8_t *scratch = fhsm_secure_zalloc(DEK_LEN);
    if (!scratch) {
        fhsm_zeroize(kek, sizeof(kek));
        token_unlock(t);
        return FHSM_RV_HOST_MEMORY;
    }
    size_t pt_len = DEK_LEN;
    fhsm_rv_t dec_rv = fhsm_aes_gcm_decrypt(
            FHSM_SLICE(kek, sizeof(kek)),
            FHSM_SLICE(nonce, 12),
            FHSM_SLICE(t->serial, strlen(t->serial)),
            FHSM_SLICE(ct, 32),
            ct + 32,                /* tag */
            scratch, &pt_len);
    fhsm_zeroize(kek, sizeof(kek));
    int verified = (dec_rv == FHSM_RV_OK && pt_len == DEK_LEN);
    if (verified && dek_out) memcpy(dek_out, scratch, DEK_LEN);
    if (verified && wrap_out) wrap_snapshot(t, role, wrap_out);
    fhsm_zeroize(scratch, DEK_LEN);
    fhsm_secure_free(scratch);

    if (verified) {
        *fails = 0;
        *until = 0;
        (void)write_header(t);
        token_unlock(t);
        return FHSM_RV_OK;
    }
    (*fails)++;
    *until = now + throttle_delay_ms(*fails);
    if (write_header(t) != FHSM_RV_OK) t->fail_unsaved = 1;
    token_unlock(t);
    return (*fails >= FHSM_PIN_MAX_FAILED) ? FHSM_RV_PIN_LOCKED
                                              : FHSM_RV_PIN_INCORRECT;
}

fhsm_rv_t fhsm_token_verify_pin(fhsm_token_t *t, fhsm_role_t role,
                                 const char *pin, size_t pin_len) {
    return token_verify_pin_dek(t, role, pin, pin_len, NULL, NULL);
}

/* PKCS#11 v3.2 §5.6.8 (C_Logout): "When C_Logout successfully executes, any
 * of the application's handles to private objects become invalid (even if a
 * user is later logged back into the token, those handles remain invalid).
 * In addition, all private session objects from sessions belonging to the
 * application are destroyed." This only dropped the DEK and the role: a
 * private session object outlived the logout, and every old handle worked
 * again after the next login. Found by pkcs11-check 0.3.0.
 *
 * The private session objects of every session are destroyed: login state
 * belongs to the token, so this logout is every session's. The private token
 * objects stay, under fresh handles taken from next_handle, so an old handle
 * finds nothing, now or after a relogin; C_FindObjects returns the new ones.
 * An object's number in the file does not change: handles are not promised
 * across processes. Public objects keep their handles, as they keep their place in
 * the public section. Values are released through obj_free_value, which
 * defers to fhsm_api_free_value, as C_CloseSession's destruction does. */
void fhsm_token_logout(fhsm_token_t *t) {
    if (!t) return;
    pthread_mutex_lock(&t->mu);
    /* DEK is kept resident only between login and logout; zeroize the
     * 32-byte buffer in place (it remains allocated for the next login). */
    if (t->dek) fhsm_zeroize(t->dek, DEK_LEN);
    t->dek_live  = 0;
    /* Closing the last session comes here whether or not anyone logged in;
     * only a logout of a logged-in token touches the objects. */
    const int was_in = t->logged_in != FHSM_ROLE_NONE;
    t->logged_in = FHSM_ROLE_NONE;

    uint32_t i = 0;
    int changed = 0;
    while (was_in && i < t->object_count) {
        fhsm_object_t *o = &t->objects[i];
        if (!obj_is_private(o)) { i++; continue; }
        if (o->owner_session != 0) {
            obj_free_value(o);
            fhsm_zeroize(o, sizeof(*o));
            if (i != t->object_count - 1) {
                t->objects[i] = t->objects[t->object_count - 1];
                fhsm_zeroize(&t->objects[t->object_count - 1], sizeof(t->objects[0]));
            }
            t->object_count--;
            changed = 1;
            continue;   /* the swapped-in entry is checked next */
        }
        o->handle = (t->next_handle == 0) ? 1 : t->next_handle;
        t->next_handle = o->handle + 1;
        changed = 1;
        i++;
    }
    if (changed) t->objects_dirty = 1;
    pthread_mutex_unlock(&t->mu);
}


/* Current per-token (per-application) login role. PKCS#11 login state is
 * shared by all sessions of the token, so access control must consult
 * this rather than a per-session role (#125 F11 : concurrent-session
 * logout). */
/* These accessors take the token mutex although each reads one word: a
 * C_Login or C_Logout in another session writes the same word under it, and
 * an unsynchronised read of it is a data race whatever its width
 * (#111-prep, tests/test_concurrency_store --login). The const is the
 * caller's view; the mutex is not part of it. */
#define TOKEN_MU(t) ((pthread_mutex_t *)&(t)->mu)

fhsm_role_t fhsm_token_current_role(const fhsm_token_t *t) {
    if (!t) return FHSM_ROLE_NONE;
    pthread_mutex_lock(TOKEN_MU(t));
    fhsm_role_t r = t->logged_in;
    pthread_mutex_unlock(TOKEN_MU(t));
    return r;
}

const char *fhsm_token_label(const fhsm_token_t *t)  { return t ? t->label  : NULL; }
const char *fhsm_token_serial(const fhsm_token_t *t) { return t ? t->serial : NULL; }
uint32_t fhsm_token_failed_count(const fhsm_token_t *t, fhsm_role_t role) {
    if (!t) return 0;
    pthread_mutex_lock(TOKEN_MU(t));
    token_refresh((fhsm_token_t *)t);
    uint32_t n = (role == FHSM_ROLE_SO) ? t->failed_so : t->failed_user;
    pthread_mutex_unlock(TOKEN_MU(t));
    return n;
}

int fhsm_token_user_initialized(const fhsm_token_t *t) {
    if (!t) return 0;
    pthread_mutex_lock(TOKEN_MU(t));
    token_refresh((fhsm_token_t *)t);
    int u = t->user_initialized;
    pthread_mutex_unlock(TOKEN_MU(t));
    return u;
}
int fhsm_token_is_locked(const fhsm_token_t *t, fhsm_role_t role) {
    return fhsm_token_failed_count(t, role) >= FHSM_PIN_MAX_FAILED;
}
uint64_t fhsm_token_throttle_remaining_ms(const fhsm_token_t *t, fhsm_role_t role) {
    if (!t) return 0;
    pthread_mutex_lock(TOKEN_MU(t));
    uint64_t until = (role == FHSM_ROLE_SO) ? t->throttle_so_until_ms
                                              : t->throttle_user_until_ms;
    pthread_mutex_unlock(TOKEN_MU(t));
    uint64_t now = now_ms();
    return (now >= until) ? 0 : (until - now);
}

/* ---------------------------------------------------------------------------
 * fhsm_token_init_user_pin --- create the user_wrap. The caller MUST be
 * logged-in as SO (so the DEK is available in clear). We :
 *   1. Derive a fresh user-KEK from PBKDF2(user_pin, fresh_salt).
 *   2. Encrypt the live DEK with AES-256-GCM under the new KEK.
 *   3. Store nonce + ct + tag in user_wrap_* and set user_initialized=1.
 * Persisted atomically.
 * ----------------------------------------------------------------------- */
fhsm_rv_t fhsm_token_init_user_pin(fhsm_token_t *t, const char *user_pin) {
    if (!t || !user_pin) return FHSM_RV_ARGUMENTS_BAD;
    if (strlen(user_pin) < 4) return FHSM_RV_PIN_INCORRECT;
    pthread_mutex_lock(&t->mu);
    fhsm_rv_t rv = FHSM_RV_USER_NOT_LOGGED_IN;
    if (t->logged_in == FHSM_ROLE_SO && t->dek_live) {
        rv = store_begin(t);
        /* Another process may have re-initialized the token. */
        if (rv == FHSM_RV_OK && !t->dek_live) rv = FHSM_RV_USER_NOT_LOGGED_IN;
    }
    if (rv != FHSM_RV_OK) { token_unlock(t); return rv; }

    /* Fresh salt + nonce for this wrap, drawn aside: a draw that fails
     * leaves the token's salt and nonce as they were. Unchecked, it left
     * them unfilled, and the wrap went ahead under them. */
    uint8_t new_salt[sizeof(t->salt_user)], new_nonce[sizeof(t->user_wrap_nonce)];
    rv = fhsm_rng_bytes(new_salt, sizeof(new_salt));
    if (rv == FHSM_RV_OK) rv = fhsm_rng_bytes(new_nonce, sizeof(new_nonce));
    if (rv != FHSM_RV_OK) goto out;
    memcpy(t->salt_user,       new_salt,  sizeof(new_salt));
    memcpy(t->user_wrap_nonce, new_nonce, sizeof(new_nonce));

    uint8_t kek[32];
    rv = fhsm_pbkdf2(FHSM_HASH_SHA256,
                                FHSM_SLICE(user_pin, strlen(user_pin)),
                                FHSM_SLICE(t->salt_user, sizeof(t->salt_user)),
                                t->pbkdf2_iter, kek, sizeof(kek));
    if (rv != FHSM_RV_OK) goto out;

    size_t ct_len = 32;   /* DEK length */
    rv = fhsm_aes_gcm_encrypt(
            FHSM_SLICE(kek, sizeof(kek)),
            FHSM_SLICE(t->user_wrap_nonce, sizeof(t->user_wrap_nonce)),
            FHSM_SLICE(t->serial, strlen(t->serial)),
            FHSM_SLICE(t->dek, DEK_LEN),
            t->user_wrap_ct, &ct_len,
            t->user_wrap_ct + DEK_LEN);
    fhsm_zeroize(kek, sizeof(kek));
    if (rv != FHSM_RV_OK) goto out;

    t->user_initialized = 1;
    t->failed_user      = 0;
    t->throttle_user_until_ms = 0;
    rv = write_header(t);

out:
    token_unlock(t);
    return rv;
}

/* ---------------------------------------------------------------------------
 * fhsm_token_set_pin --- change a role's PIN: the DEK is wrapped again under
 * PBKDF2(new_pin). The DEK itself does not change.
 *
 * The old PIN is verified by unwrapping the DEK with it, into a scratch
 * buffer, and that copy is what is wrapped again. The login state is neither
 * needed nor changed, so this serves the three states PKCS#11 v3.2 gives
 * C_SetPIN (§5.4.7): the user or the SO logged in, and nobody logged in,
 * where it is the user's PIN that changes.
 *
 * It used to verify the old PIN through fhsm_token_login, which answers
 * CKR_USER_ALREADY_LOGGED_IN before it looks at a PIN when the role is the
 * current one -- every call from a logged-in session -- and which, from a
 * session that was not logged in, would have logged the token in as a side
 * effect. C_SetPIN refused that second case itself, so no state was left in
 * which a PIN could be changed (#36).
 *
 * A wrong old PIN counts as a failed attempt and is throttled, as in
 * fhsm_token_verify_pin: C_SetPIN is not a PIN oracle.
 *
 * The check and the install are two holds of t->mu, with the RNG and, for
 * a caller that lost the race, the other call's PBKDF2 between them. Calls
 * from the same old PIN in several sessions each found it, and each
 * installed its own: all answered CKR_OK, and only the last PIN worked. A
 * PIN rotation could be undone by whoever held the old PIN (#46). The wrap
 * the old PIN opened is now kept, and the new one is installed only over
 * it: a call that finds another PIN in place is CKR_PIN_INCORRECT, as it
 * would be after the other in any serial order. It does not count as a
 * failed attempt: the caller did know the PIN that was current.
 * ----------------------------------------------------------------------- */
fhsm_rv_t fhsm_token_set_pin(fhsm_token_t *t, fhsm_role_t role,
                              const char *old_pin, const char *new_pin) {
    if (!t || !old_pin || !new_pin) return FHSM_RV_ARGUMENTS_BAD;
    if (role != FHSM_ROLE_SO && role != FHSM_ROLE_USER)
        return FHSM_RV_ARGUMENTS_BAD;
    if (strlen(new_pin) < 4) return FHSM_RV_PIN_INCORRECT;

    pthread_mutex_lock(&t->mu);
    token_refresh(t);
    int no_user_pin = (role == FHSM_ROLE_USER && !t->user_initialized);
    pthread_mutex_unlock(&t->mu);
    if (no_user_pin) return 0x00000102u;   /* CKR_USER_PIN_NOT_INITIALIZED */

    uint8_t *dek = fhsm_secure_zalloc(DEK_LEN);
    if (!dek) return FHSM_RV_HOST_MEMORY;
    uint8_t verified_wrap[WRAP_SNAP_LEN], current_wrap[WRAP_SNAP_LEN];

    /* Step 1 : the old PIN. old_pin really is a C string here: it arrived
     * through fhsm_copy_to_cstr in C_SetPIN. */
    fhsm_rv_t rv = token_verify_pin_dek(t, role, old_pin, strlen(old_pin), dek,
                                        verified_wrap);
    if (rv != FHSM_RV_OK) {
        fhsm_zeroize(dek, DEK_LEN);
        fhsm_secure_free(dek);
        return rv;
    }

    /* Step 2 : wrap that DEK under the new PIN. The new salt, nonce and
     * ciphertext are built aside and installed together, so a failure leaves
     * the old PIN in place. */
    uint8_t new_salt[16], new_nonce[12], new_ct[DEK_LEN + 16], kek[32];
    rv = fhsm_rng_bytes(new_salt, sizeof(new_salt));
    if (rv == FHSM_RV_OK) rv = fhsm_rng_bytes(new_nonce, sizeof(new_nonce));
    if (rv != FHSM_RV_OK) {
        fhsm_zeroize(dek, DEK_LEN);
        fhsm_secure_free(dek);
        return rv;
    }

    pthread_mutex_lock(&t->mu);
    rv = store_begin(t);
    if (rv != FHSM_RV_OK) goto out;
    /* The token may have been re-initialised between the two steps. If the
     * DEK is live, the one just unwrapped must still be it. */
    if (t->dek_live && t->dek && fhsm_ct_memcmp(t->dek, dek, DEK_LEN) != 0) {
        rv = FHSM_RV_FUNCTION_FAILED;
        goto out;
    }
    /* And the PIN verified must still be the PIN in place: another C_SetPIN
     * from the same old PIN may have installed its own since (#46), in this
     * process or in another. */
    wrap_snapshot(t, role, current_wrap);
    if (memcmp(current_wrap, verified_wrap, WRAP_SNAP_LEN) != 0) {
        rv = FHSM_RV_PIN_INCORRECT;
        goto out;
    }
    rv = fhsm_pbkdf2(FHSM_HASH_SHA256,
                      FHSM_SLICE(new_pin, strlen(new_pin)),
                      FHSM_SLICE(new_salt, sizeof(new_salt)),
                      t->pbkdf2_iter, kek, sizeof(kek));
    if (rv != FHSM_RV_OK) goto out;

    size_t ct_len = DEK_LEN;
    rv = fhsm_aes_gcm_encrypt(
            FHSM_SLICE(kek, sizeof(kek)),
            FHSM_SLICE(new_nonce, sizeof(new_nonce)),
            FHSM_SLICE(t->serial, strlen(t->serial)),
            FHSM_SLICE(dek, DEK_LEN),
            new_ct, &ct_len,
            new_ct + DEK_LEN);
    if (rv != FHSM_RV_OK) goto out;

    memcpy((role == FHSM_ROLE_SO) ? t->salt_so       : t->salt_user,
           new_salt,  sizeof(new_salt));
    memcpy((role == FHSM_ROLE_SO) ? t->so_wrap_nonce : t->user_wrap_nonce,
           new_nonce, sizeof(new_nonce));
    memcpy((role == FHSM_ROLE_SO) ? t->so_wrap_ct    : t->user_wrap_ct,
           new_ct,    sizeof(new_ct));
    rv = write_header(t);
out:
    token_unlock(t);
    fhsm_zeroize(kek, sizeof(kek));
    fhsm_zeroize(new_ct, sizeof(new_ct));
    fhsm_zeroize(dek, DEK_LEN);
    fhsm_secure_free(dek);
    fhsm_zeroize(verified_wrap, sizeof verified_wrap);
    fhsm_zeroize(current_wrap, sizeof current_wrap);
    (void)fhsm_audit_event(FHSM_EV_SET_PIN, -1, -1, role, rv, FHSM_AUDIT_END);
    return rv;
}

/* ---------------------------------------------------------------------------
 * fhsm_token_reinit --- C_InitToken on an existing token. All objects are
 * destroyed (when we wire them), DEK is regenerated, both failure counters
 * are cleared, the new SO PIN replaces the old one. User PIN is reset to
 * "uninitialized" state and must be re-set via C_InitPIN.
 * ----------------------------------------------------------------------- */
fhsm_rv_t fhsm_token_reinit(fhsm_token_t *t, const char *new_so_pin,
                             const char *label) {
    if (!t || !new_so_pin || !label) return FHSM_RV_ARGUMENTS_BAD;
    if (strlen(new_so_pin) < 4) return FHSM_RV_PIN_INCORRECT;

    /* Everything random is drawn first, before the token is touched: a draw
     * that fails leaves the token as it was. Unchecked, a failed draw left
     * the wiped fields at zero and the new DEK as the old one or as zeros,
     * and the token was written that way. */
    uint8_t s[8], new_salt[sizeof(t->salt_so)], new_nonce[sizeof(t->so_wrap_nonce)];
    uint8_t *new_dek = fhsm_secure_zalloc(DEK_LEN);
    if (!new_dek) return FHSM_RV_HOST_MEMORY;
    fhsm_rv_t rv = fhsm_rng_bytes(s, sizeof(s));
    if (rv == FHSM_RV_OK) rv = fhsm_rng_bytes(new_salt, sizeof(new_salt));
    if (rv == FHSM_RV_OK) rv = fhsm_rng_bytes(new_nonce, sizeof(new_nonce));
    if (rv == FHSM_RV_OK) rv = fhsm_rng_bytes(new_dek, DEK_LEN);

    /* A sealed token is sealed again, to the new DEK. The companion kept the
     * old one, so the first login after a C_InitToken unsealed a DEK that no
     * longer matched and answered CKR_DEVICE_ERROR, then and on every login
     * after: the token was dead until {path}.tpm was deleted by hand
     * (tests/test_tpm.c [G]). Sealed now, before the token is touched, to
     * {path}.tpm.new; put in place once the token file is written, dropped
     * if it is not. A token whose companion exists stays sealed even when
     * FHSM_TPM_SEALING is no longer set, as login still requires it. */
    const int reseal = fhsm_token_tpm_required() || fhsm_token_tpm_blob_exists(t->path);
    if (rv == FHSM_RV_OK && reseal) {
        rv = fhsm_token_tpm_seal_stage(t->path, new_dek);
        if (rv != FHSM_RV_OK)
            (void)fhsm_audit_event(FHSM_EV_SEAL_FAILURE, -1, -1,
                                    FHSM_ROLE_SO, rv, "tpm-seal-reinit", FHSM_AUDIT_END);
    }
    if (rv != FHSM_RV_OK) {
        fhsm_secure_free(new_dek);
        (void)fhsm_audit_event(FHSM_EV_TOKEN_REINIT, -1, -1, FHSM_ROLE_SO, rv,
                                "label", label, FHSM_AUDIT_END);
        return rv;
    }

    pthread_mutex_lock(&t->mu);

    /* The SO PIN was verified against the token this process knows. If another
     * process has re-initialized it since, that is not the token on disk, and
     * the PIN presented may not be its. */
    rv = file_lock(t);
    if (rv == FHSM_RV_OK && !file_is_ours(t)) rv = FHSM_RV_PIN_INCORRECT;
    if (rv != FHSM_RV_OK) {
        fhsm_secure_free(new_dek);
        goto out;
    }

    /* Wipe the old wraps and reset all volatile state. */
    fhsm_zeroize(t->so_wrap_ct,      sizeof(t->so_wrap_ct));
    fhsm_zeroize(t->so_wrap_nonce,   sizeof(t->so_wrap_nonce));
    fhsm_zeroize(t->user_wrap_ct,    sizeof(t->user_wrap_ct));
    fhsm_zeroize(t->user_wrap_nonce, sizeof(t->user_wrap_nonce));
    fhsm_zeroize(t->salt_so,         sizeof(t->salt_so));
    fhsm_zeroize(t->salt_user,       sizeof(t->salt_user));

    snprintf(t->label, sizeof(t->label), "%s", label);
    /* Fresh serial. */
    snprintf(t->serial, sizeof(t->serial),
              "FHSM-%02x%02x%02x%02x%02x%02x%02x%02x",
              s[0],s[1],s[2],s[3],s[4],s[5],s[6],s[7]);

    /* Fresh salts + iterations. */
    memcpy(t->salt_so, new_salt, sizeof(new_salt));
    t->pbkdf2_iter = 200000;

    /* Regenerate DEK: the one drawn above takes the old one's place. */
    if (t->dek) fhsm_secure_free(t->dek);
    t->dek = new_dek;
    new_dek = NULL;
    t->dek_live = 1;

    /* C_InitToken destroys every object. The ones loaded in memory went on
     * being written, under the new DEK, by the next write; the store is
     * emptied here so that the write below starts the token with none. */
    objects_free_all(t);
    t->objects_public = 0;
    t->object_count   = 0;
    t->next_handle    = 1;
    t->next_sid       = 1;
    t->ident_below    = 0;
    t->pending_gone_n = 0;
    t->have_blob      = 0;
    t->stale          = 0;
    t->objects_loaded = 1;
    t->objects_dirty  = 0;

    /* Wrap with new SO PIN. */
    uint8_t kek[32];
    rv = fhsm_pbkdf2(FHSM_HASH_SHA256,
                      FHSM_SLICE(new_so_pin, strlen(new_so_pin)),
                      FHSM_SLICE(t->salt_so, sizeof(t->salt_so)),
                      t->pbkdf2_iter, kek, sizeof(kek));
    if (rv != FHSM_RV_OK) goto out;

    memcpy(t->so_wrap_nonce, new_nonce, sizeof(new_nonce));
    size_t ct_len = 32;
    rv = fhsm_aes_gcm_encrypt(
            FHSM_SLICE(kek, sizeof(kek)),
            FHSM_SLICE(t->so_wrap_nonce, sizeof(t->so_wrap_nonce)),
            FHSM_SLICE(t->serial, strlen(t->serial)),
            FHSM_SLICE(t->dek, DEK_LEN),
            t->so_wrap_ct, &ct_len,
            t->so_wrap_ct + DEK_LEN);
    fhsm_zeroize(kek, sizeof(kek));
    if (rv != FHSM_RV_OK) goto out;

    /* Reset counters, user state. */
    t->user_initialized = 0;
    t->failed_so = t->failed_user = 0;
    t->throttle_so_until_ms = t->throttle_user_until_ms = 0;
    t->logged_in = FHSM_ROLE_NONE;

    rv = write_atomic(t);
    if (reseal && rv == FHSM_RV_OK) {
        rv = fhsm_token_tpm_seal_commit(t->path);
        (void)fhsm_audit_event(rv == FHSM_RV_OK ? FHSM_EV_SEAL_SUCCESS
                                                : FHSM_EV_SEAL_FAILURE,
                                -1, -1, FHSM_ROLE_SO, rv,
                                "tpm-seal-reinit", FHSM_AUDIT_END);
    }

out:
    if (reseal && rv != FHSM_RV_OK) fhsm_token_tpm_seal_abort(t->path);
    token_unlock(t);
    (void)fhsm_audit_event(FHSM_EV_TOKEN_REINIT, -1, -1, FHSM_ROLE_SO, rv,
                            "label", t->label, FHSM_AUDIT_END);
    return rv;
}
/* ---------------------------------------------------------------------------
 * Object store API. A token object needs the token logged in (SO or USER):
 * the DEK is required to read or write the blob. A public session object
 * does not (#45); see obj_may_change.
 * ----------------------------------------------------------------------- */
fhsm_rv_t fhsm_token_object_add(fhsm_token_t *t, uint32_t cko_class,
                                 uint32_t ckk_type, const char *label,
                                 const uint8_t *value, size_t value_len,
                                 const uint8_t *id,    size_t id_len,
                                 uint8_t flags, uint32_t *out_handle) {
    return fhsm_token_object_add_ex(t, cko_class, ckk_type, label, value,
                                    value_len, id, id_len, flags, 0, 0,
                                    out_handle);
}

fhsm_rv_t fhsm_token_object_add_ex(fhsm_token_t *t, uint32_t cko_class,
                                    uint32_t ckk_type, const char *label,
                                    const uint8_t *value, size_t value_len,
                                    const uint8_t *id,    size_t id_len,
                                    uint8_t flags, uint8_t flags3,
                                    uint32_t owner_session,
                                    uint32_t *out_handle) {
    if (!t || !out_handle) return FHSM_RV_ARGUMENTS_BAD;
    if (value_len > FHSM_OBJ_VALUE_MAX) return FHSM_RV_KEY_SIZE_RANGE;
    if (id_len > 32) return FHSM_RV_ARGUMENTS_BAD;
    /* FHSM_OBJF3_PENDING is the store's: a copy does not inherit it. */
    flags3 &= (uint8_t)~FHSM_OBJF3_PENDING;
    pthread_mutex_lock(&t->mu);
    const int store = t->dek_live && t->objects_loaded;
    /* Without the store, only a public object, and only where the objects in
     * memory can be read: a token whose view could not be loaded answers
     * every read CKR_USER_NOT_LOGGED_IN, and an object made there could not
     * be used. Whether it is public is decided below, on the object as it
     * will be.
     *
     * A token object made here is pending (#45): written in clear in the
     * public section until the next login takes it into the store. So it
     * must be fit for the section -- not a private key, not sensitive --
     * which a public session object, never written, need not be. */
    if (!store && !t->objects_loaded && !t->objects_public) {
        pthread_mutex_unlock(&t->mu);
        return FHSM_RV_USER_NOT_LOGGED_IN;
    }
    if (!store) {
        fhsm_object_t *probe = calloc(1, sizeof(*probe));
        if (!probe) { pthread_mutex_unlock(&t->mu); return FHSM_RV_HOST_MEMORY; }
        probe->class = cko_class;
        probe->flags = flags;
        probe->flags3 = flags3;
        const int refuse = owner_session != 0 ? obj_is_private(probe)
                                              : !obj_is_public(probe);
        free(probe);
        if (refuse) {
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_USER_NOT_LOGGED_IN;
        }
        if (owner_session == 0) flags3 |= FHSM_OBJF3_PENDING;
    }
    if (owner_session == 0) {
        fhsm_rv_t br = store_begin(t);
        /* Another process may have re-initialized the token: this one is then
         * logged out, and what was decided above no longer holds. */
        if (br == FHSM_RV_OK && store != (t->dek_live && t->objects_loaded))
            br = FHSM_RV_USER_NOT_LOGGED_IN;
        if (br != FHSM_RV_OK) { token_unlock(t); return br; }
    }
    if (t->object_count >= FHSM_MAX_OBJECTS) {
        /* Token storage is full --- this is CKR_DEVICE_MEMORY (token
         * out of room), not CKR_HOST_MEMORY (host RAM). #125 finding
         * I1. Raise FHSM_MAX_OBJECTS at build time if needed. */
        token_unlock(t);
        return FHSM_RV_DEVICE_MEMORY;
    }
    /* The object's tag, drawn before the slot is touched. This was
     *     do fhsm_rng_bytes(tag) while (!tag_set(tag));
     * with the return unchecked: once the module is in its error state the
     * RNG writes nothing, the tag stays zero, and the loop never ended, with
     * the token's lock held. An all-zero draw is retried; a failed one ends
     * the call. One that another object has is drawn again: CKA_UNIQUE_ID is
     * made from it. */
    uint8_t ptag[FHSM_OBJ_TAG_LEN] = {0};
    do {
        fhsm_rv_t tr = fhsm_rng_bytes(ptag, sizeof(ptag));
        if (tr != FHSM_RV_OK) { token_unlock(t); return tr; }
    } while (!tag_set(ptag) || tag_taken(t, ptag));
    fhsm_object_t *o = &t->objects[t->object_count];
    memset(o, 0, sizeof(*o));
    o->handle    = (t->next_handle == 0) ? 1 : t->next_handle;
    o->class     = cko_class;
    o->key_type  = ckk_type;
    o->value_len = (uint32_t)value_len;
    if (label) snprintf((char*)o->label, FHSM_OBJ_LABEL_LEN, "%s", label);
    if (value && value_len) {
        fhsm_rv_t ar = obj_alloc_value(o, value_len,
                                        (flags & FHSM_OBJF_SENSITIVE) != 0);
        if (ar != FHSM_RV_OK) { token_unlock(t); return ar; }
        memcpy(o->value, value, value_len);
    }
    if (id && id_len)       { memcpy(o->id, id, id_len); o->id_len = (uint32_t)id_len; }
    o->flags = flags;
    o->flags3 = flags3;
    memcpy(o->obj_tag, ptag, FHSM_OBJ_TAG_LEN);
    if (!(flags & FHSM_OBJF_SENSITIVE))  o->flags3 |= FHSM_OBJF3_WAS_NOT_SENSITIVE;
    if (flags & FHSM_OBJF_EXTRACTABLE)   o->flags3 |= FHSM_OBJF3_WAS_EXTRACTABLE;
    /* A session object made here is one from the start and is never written.
     * Made as a token object and then marked, as fhsm_token_object_mark_session
     * does, it is written to the file with its value first. */
    o->owner_session = owner_session;

    /* Its number in the file: the handle, unless another process has already
     * given that number. */
    if (owner_session == 0) {
        o->sid = o->handle > t->next_sid ? o->handle : t->next_sid;
        if (o->sid == 0) o->sid = 1;
        t->next_sid = o->sid + 1;
    }

    t->object_count++;
    t->next_handle = o->handle + 1;
    *out_handle = o->handle;
    fhsm_rv_t rv = obj_commit(t, o);
    token_unlock(t);
    (void)fhsm_audit_event(FHSM_EV_OBJECT_CREATE, -1, -1, t->logged_in, rv,
                            "label", label ? label : "", FHSM_AUDIT_END);
    return rv;
}

fhsm_rv_t fhsm_token_object_get(fhsm_token_t *t, uint32_t handle,
                                 const uint8_t **value, size_t *value_len,
                                 uint32_t *out_class, uint32_t *out_key_type) {
    if (!t) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    if (!t->objects_loaded && !t->objects_public) {
        pthread_mutex_unlock(&t->mu);
        return FHSM_RV_USER_NOT_LOGGED_IN;
    }
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            if (value)        *value = t->objects[i].value;
            if (value_len)    *value_len = t->objects[i].value_len;
            if (out_class)    *out_class = t->objects[i].class;
            if (out_key_type) *out_key_type = t->objects[i].key_type;
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_OK;
        }
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

/* Mark an existing object as a session object owned by `owner_session`
 * (non-zero). Session objects are not persisted, so this re-writes the
 * token image (dropping the object from disk) and is destroyed on
 * C_CloseSession. #125. */
fhsm_rv_t fhsm_token_object_set_usage(fhsm_token_t *t, uint32_t handle,
                                      uint8_t usage_flags) {
    if (!t) return FHSM_RV_ARGUMENTS_BAD;
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            if (!obj_may_change(t, &t->objects[i])) {
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            t->objects[i].usage_flags = usage_flags;
            fhsm_rv_t rv = obj_commit(t, &t->objects[i]);
            token_unlock(t);
            return rv;
        }
    }
    fhsm_rv_t miss = obj_missing(t);
    token_unlock(t);
    return miss;
}

fhsm_rv_t fhsm_token_object_clear_usage(fhsm_token_t *t, uint32_t handle,
                                        uint8_t possible, uint8_t clear) {
    if (!t) return FHSM_RV_ARGUMENTS_BAD;
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            fhsm_object_t *o = &t->objects[i];
            if (!obj_may_change(t, o)) {
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            /* 0x80: the object carries explicit usage. */
            uint8_t u = o->usage_flags;
            if (!(u & 0x80u)) u = (uint8_t)(0x80u | possible);
            o->usage_flags = (uint8_t)(u & (uint8_t)~(clear & 0x7Fu));
            fhsm_rv_t rv = obj_commit(t, o);
            token_unlock(t);
            return rv;
        }
    }
    fhsm_rv_t miss = obj_missing(t);
    token_unlock(t);
    return miss;
}

fhsm_rv_t fhsm_token_object_get_usage(fhsm_token_t *t, uint32_t handle,
                                      uint8_t *out) {
    if (!t || !out) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            *out = t->objects[i].usage_flags;
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_OK;
        }
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

fhsm_rv_t fhsm_token_object_mark_session(fhsm_token_t *t, uint32_t handle,
                                         uint32_t owner_session) {
    if (!t || owner_session == 0) return FHSM_RV_ARGUMENTS_BAD;
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    /* A change needs the store, and the DEK to write it: not the public view
     * read before login, not the store left in memory after a logout. */
    if (!t->dek_live || !t->objects_loaded) {
        token_unlock(t);
        return FHSM_RV_USER_NOT_LOGGED_IN;
    }
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            t->objects[i].owner_session = owner_session;
            t->objects_dirty = 1;
            fhsm_rv_t rv = write_atomic(t);   /* now skips this object */
            token_unlock(t);
            return rv;
        }
    }
    token_unlock(t);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

/* Destroy every session object owned by `owner_session`. Called from
 * C_CloseSession so a closing session does not leak its session objects
 * (nor leave them for a reused session handle to inherit). #125. */
fhsm_rv_t fhsm_token_destroy_session_objects(fhsm_token_t *t,
                                             uint32_t owner_session) {
    if (!t || owner_session == 0) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    uint32_t i = 0;
    while (i < t->object_count) {
        if (t->objects[i].owner_session == owner_session) {
            obj_free_value(&t->objects[i]);
            fhsm_zeroize(&t->objects[i], sizeof(t->objects[i]));
            if (i != t->object_count - 1) {
                t->objects[i] = t->objects[t->object_count - 1];
                fhsm_zeroize(&t->objects[t->object_count - 1],
                             sizeof(t->objects[0]));
            }
            t->object_count--;
            /* do not advance i : the swapped-in entry must be checked */
        } else {
            i++;
        }
    }
    /* Session objects are not in the file, so their going changes nothing
     * there. This used to rewrite it anyway -- without the DEK, a copy of
     * what was on disk. */
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_OK;
}

fhsm_rv_t fhsm_token_object_find(fhsm_token_t *t,
                                  const uint32_t *opt_class,
                                  const char     *opt_label,
                                  uint32_t *handles_out, size_t cap,
                                  size_t *count_out) {
    if (!t || !count_out) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    token_refresh(t);
    if (!t->objects_loaded && !t->objects_public) {
        *count_out = 0;
        pthread_mutex_unlock(&t->mu);
        return FHSM_RV_USER_NOT_LOGGED_IN;
    }
    size_t k = 0;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        const fhsm_object_t *o = &t->objects[i];
        if (opt_class && *opt_class != o->class) continue;
        if (opt_label && strncmp((const char*)o->label, opt_label,
                                  FHSM_OBJ_LABEL_LEN) != 0) continue;
        if (handles_out && k < cap) handles_out[k] = o->handle;
        k++;
    }
    *count_out = k;
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_OK;
}

fhsm_rv_t fhsm_token_object_get_label(fhsm_token_t *t, uint32_t handle,
                                       const char **out, size_t *out_len) {
    if (!t || !out || !out_len) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            static _Thread_local char copy[FHSM_OBJ_LABEL_LEN];
            *out_len = strnlen((const char*)t->objects[i].label,
                                FHSM_OBJ_LABEL_LEN);
            memcpy(copy, t->objects[i].label, *out_len);
            *out     = copy;
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_OK;
        }
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

/* CK_DATE / CKA_APPLICATION accessors. Persisted by the v3 record.
 *
 * The setter writes the token. At creation it did not need to: the call
 * that follows it, set_usage, wrote the file. C_SetAttributeValue has no such
 * follower, and a date set there would have lived until the process ended. */
fhsm_rv_t fhsm_token_object_set_meta(fhsm_token_t *t, uint32_t handle,
                                     const uint8_t *start, size_t start_len,
                                     const uint8_t *end,   size_t end_len,
                                     const uint8_t *app,   size_t app_len) {
    if (!t) return FHSM_RV_ARGUMENTS_BAD;
    if (start_len > 8 || end_len > 8 || app_len > FHSM_OBJ_LABEL_LEN)
        return FHSM_RV_ATTRIBUTE_VALUE_INVALID;
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            if (!obj_may_change(t, &t->objects[i])) {
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            fhsm_object_t *o = &t->objects[i];
            if (start) { memcpy(o->start_date, start, start_len);
                         o->start_date_len = (uint8_t)start_len; }
            if (end)   { memcpy(o->end_date, end, end_len);
                         o->end_date_len = (uint8_t)end_len; }
            if (app)   { memcpy(o->application, app, app_len);
                         o->application_len = (uint8_t)app_len; }
            fhsm_rv_t rv = obj_commit(t, &t->objects[i]);
            token_unlock(t);
            return rv;
        }
    }
    fhsm_rv_t miss = obj_missing(t);
    token_unlock(t);
    return miss;
}

fhsm_rv_t fhsm_token_object_get_meta(fhsm_token_t *t, uint32_t handle,
                                     fhsm_obj_meta_t which,
                                     const uint8_t **out, size_t *out_len) {
    if (!t || !out || !out_len) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            fhsm_object_t *o = &t->objects[i];
            static _Thread_local uint8_t copy[FHSM_OBJ_LABEL_LEN];
            const uint8_t *src;
            switch (which) {
                case FHSM_OBJ_META_START_DATE:
                    src = o->start_date;  *out_len = o->start_date_len;  break;
                case FHSM_OBJ_META_END_DATE:
                    src = o->end_date;    *out_len = o->end_date_len;    break;
                case FHSM_OBJ_META_APPLICATION:
                    src = o->application; *out_len = o->application_len; break;
                case FHSM_OBJ_META_OBJECT_ID:
                    src = o->object_id;   *out_len = o->object_id_len;   break;
                case FHSM_OBJ_META_HASH_SUBJECT_PUBKEY:
                    src = o->hash_subj;   *out_len = o->hash_subj_len;   break;
                case FHSM_OBJ_META_HASH_ISSUER_PUBKEY:
                    src = o->hash_iss;    *out_len = o->hash_iss_len;    break;
                default:
                    pthread_mutex_unlock(&t->mu);
                    return FHSM_RV_ARGUMENTS_BAD;
            }
            memcpy(copy, src, *out_len);
            *out = copy;
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_OK;
        }
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

fhsm_rv_t fhsm_token_object_get_id(fhsm_token_t *t, uint32_t handle,
                                    const uint8_t **out, size_t *out_len) {
    if (!t || !out || !out_len) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            static _Thread_local uint8_t copy[sizeof(t->objects[i].id)];
            *out_len = t->objects[i].id_len;
            memcpy(copy, t->objects[i].id, *out_len);
            *out     = copy;
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_OK;
        }
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

fhsm_rv_t fhsm_token_object_get_flags(fhsm_token_t *t, uint32_t handle,
                                       uint8_t *out_flags) {
    if (!t || !out_flags) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            *out_flags = t->objects[i].flags;
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_OK;
        }
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

/* Report whether `handle` is a token (persisted) object. A session object
 * has owner_session != 0 ; a token object has owner_session == 0. Used by
 * C_DestroyObject to enforce CKR_SESSION_READ_ONLY on read-only sessions
 * (#125 TestROTokenObjectMutation). Returns KEY_HANDLE_INVALID if absent. */
fhsm_rv_t fhsm_token_object_is_token(fhsm_token_t *t, uint32_t handle,
                                     int *out_is_token) {
    if (!t || !out_is_token) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            *out_is_token = (t->objects[i].owner_session == 0);
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_OK;
        }
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

/* ---------------------------------------------------------------------------
 * Mutation accessors (v1.3.0+) --- shared helper finds the object and
 * applies a small mutation, then atomically persists. The token must be
 * logged in (DEK present + objects_loaded) ; otherwise the function
 * returns FHSM_RV_USER_NOT_LOGGED_IN to mirror fhsm_token_object_destroy.
 *
 * Pattern duplicated three times rather than refactored behind a
 * function-pointer indirection : the bodies are tiny, each one has a
 * different argument shape, and the duplication is auditable at a
 * glance. ALC_DVS prefers small repetitive code over abstraction that
 * obscures the per-attribute write boundary.
 * ----------------------------------------------------------------------- */
/* CKA_ALLOWED_MECHANISMS.
 *
 * Setting it always marks it present, including with count 0: an empty list is
 * a real answer -- it allows nothing -- and it is the case pkcs11-check sends
 * on purpose. There is deliberately no "unset" call. The attribute is fixed at
 * creation in this module, and a later unset would be a restriction that can
 * be lifted by the same caller it restricts.
 *
 * A count above the cap is refused rather than truncated. Truncating would
 * store a shorter list than the caller asked for, and a shorter allow-list
 * silently forbids mechanisms the caller meant to permit -- which looks like
 * the module failing at the mechanism rather than at the attribute. */
fhsm_rv_t fhsm_token_object_set_allowed_mechs(fhsm_token_t *t, uint32_t handle,
                                               const uint32_t *mechs,
                                               uint8_t count) {
    if (!t || (count > 0 && !mechs)) return FHSM_RV_ARGUMENTS_BAD;
    if (count > FHSM_POLICY_MECH_MAX) return FHSM_RV_ATTRIBUTE_VALUE_INVALID;
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            if (!obj_may_change(t, &t->objects[i])) {
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            fhsm_object_t *o = &t->objects[i];
            memset(o->allowed, 0, sizeof(o->allowed));
            for (uint8_t k = 0; k < count; ++k) o->allowed[k] = mechs[k];
            o->allowed_count = count;
            o->flags2 |= FHSM_OBJF2_HAS_ALLOWED_MECH;
            fhsm_rv_t rv = obj_commit(t, &t->objects[i]);
            token_unlock(t);
            return rv;
        }
    }
    fhsm_rv_t miss = obj_missing(t);
    token_unlock(t);
    return miss;
}

/* Read it back. *io_count is the caller's capacity on entry, the stored count
 * on return; FHSM_RV_BUFFER_TOO_SMALL if the capacity is short, with the
 * needed count written, which is the shape C_GetAttributeValue wants.
 *
 * Presence is not in the count -- ask fhsm_token_object_get_flags2 for
 * FHSM_OBJF2_HAS_ALLOWED_MECH. A caller that reads count 0 and concludes "no
 * restriction" has inverted the one case this attribute exists to express. */
fhsm_rv_t fhsm_token_object_get_allowed_mechs(fhsm_token_t *t, uint32_t handle,
                                               uint32_t *out, uint8_t *io_count) {
    if (!t || !io_count) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    if (!t->objects_loaded && !t->objects_public) {
        pthread_mutex_unlock(&t->mu);
        return FHSM_RV_USER_NOT_LOGGED_IN;
    }
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            const fhsm_object_t *o = &t->objects[i];
            uint8_t cap = *io_count;
            *io_count = o->allowed_count;
            if (!out) {                      /* size query */
                pthread_mutex_unlock(&t->mu);
                return FHSM_RV_OK;
            }
            if (cap < o->allowed_count) {
                pthread_mutex_unlock(&t->mu);
                return FHSM_RV_BUFFER_TOO_SMALL;
            }
            for (uint8_t k = 0; k < o->allowed_count; ++k) out[k] = o->allowed[k];
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_OK;
        }
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

/* Is `mech` permitted for this object?
 *
 * FHSM_RV_OK when it is, FHSM_RV_MECHANISM_INVALID when it is not, and
 * FHSM_RV_OK when the object carries no CKA_ALLOWED_MECHANISMS at all -- an
 * absent list is not an empty one.
 *
 * An unknown handle answers FHSM_RV_OK rather than refusing: the caller is
 * about to look the handle up itself and will produce the right error for it.
 * Answering CKR_MECHANISM_INVALID here would report a bad handle as a bad
 * mechanism, which is the sort of misattribution that costs an afternoon. */
fhsm_rv_t fhsm_token_object_mech_allowed(fhsm_token_t *t, uint32_t handle,
                                          uint32_t mech) {
    if (!t) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    if (!t->objects_loaded && !t->objects_public) {
        pthread_mutex_unlock(&t->mu);
        return FHSM_RV_OK;
    }
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            const fhsm_object_t *o = &t->objects[i];
            if (!(o->flags2 & FHSM_OBJF2_HAS_ALLOWED_MECH)) {
                pthread_mutex_unlock(&t->mu);
                return FHSM_RV_OK;           /* absent: everything permitted */
            }
            for (uint8_t k = 0; k < o->allowed_count; ++k) {
                if (o->allowed[k] == mech) {
                    pthread_mutex_unlock(&t->mu);
                    return FHSM_RV_OK;
                }
            }
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_MECHANISM_INVALID;
        }
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_OK;
}

/* The three nested templates live in three pairs of fields rather than in one
 * array indexed by `which`. An array would make this function shorter and
 * would also make a wrong index silently read a different policy -- a wrap
 * template enforced as an unwrap one, with nothing to say so. The switch is
 * longer and cannot do that. */
static fhsm_policy_attr_t *tmpl_slot(fhsm_object_t *o, fhsm_tmpl_which_t which,
                                      uint8_t **out_count) {
    switch (which) {
        case FHSM_TMPL_WRAP:   *out_count = &o->wrap_count;   return o->wrap;
        case FHSM_TMPL_UNWRAP: *out_count = &o->unwrap_count; return o->unwrap;
        case FHSM_TMPL_DERIVE: *out_count = &o->derive_count; return o->derive;
    }
    *out_count = NULL;
    return NULL;
}

static uint8_t tmpl_present_bit(fhsm_tmpl_which_t which) {
    switch (which) {
        case FHSM_TMPL_WRAP:   return FHSM_OBJF2_HAS_WRAP_TMPL;
        case FHSM_TMPL_UNWRAP: return FHSM_OBJF2_HAS_UNWRAP_TMPL;
        case FHSM_TMPL_DERIVE: return FHSM_OBJF2_HAS_DERIVE_TMPL;
    }
    return 0;
}

fhsm_rv_t fhsm_token_object_set_tmpl(fhsm_token_t *t, uint32_t handle,
                                      fhsm_tmpl_which_t which,
                                      const fhsm_policy_attr_t *a,
                                      uint8_t count) {
    if (!t || (count > 0 && !a)) return FHSM_RV_ARGUMENTS_BAD;
    if (count > FHSM_POLICY_ATTR_MAX) return FHSM_RV_ATTRIBUTE_VALUE_INVALID;
    uint8_t bit = tmpl_present_bit(which);
    if (!bit) return FHSM_RV_ARGUMENTS_BAD;
    for (uint8_t k = 0; k < count; ++k) {
        if (a[k].len > FHSM_POLICY_VALUE_MAX) return FHSM_RV_ATTRIBUTE_VALUE_INVALID;
        if (a[k].kind == FHSM_POLICY_KIND_NONE
            || a[k].kind > FHSM_POLICY_KIND_BYTES)
            return FHSM_RV_ATTRIBUTE_VALUE_INVALID;
    }
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            if (!obj_may_change(t, &t->objects[i])) {
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            fhsm_object_t *o = &t->objects[i];
            uint8_t *cnt = NULL;
            fhsm_policy_attr_t *slot = tmpl_slot(o, which, &cnt);
            if (!slot) { token_unlock(t); return FHSM_RV_ARGUMENTS_BAD; }
            memset(slot, 0, sizeof(fhsm_policy_attr_t) * FHSM_POLICY_ATTR_MAX);
            for (uint8_t k = 0; k < count; ++k) slot[k] = a[k];
            *cnt = count;
            o->flags2 |= bit;
            fhsm_rv_t rv = obj_commit(t, &t->objects[i]);
            token_unlock(t);
            return rv;
        }
    }
    fhsm_rv_t miss = obj_missing(t);
    token_unlock(t);
    return miss;
}

fhsm_rv_t fhsm_token_object_get_tmpl(fhsm_token_t *t, uint32_t handle,
                                      fhsm_tmpl_which_t which,
                                      fhsm_policy_attr_t *out,
                                      uint8_t *io_count) {
    if (!t || !io_count) return FHSM_RV_ARGUMENTS_BAD;
    if (!tmpl_present_bit(which)) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    if (!t->objects_loaded && !t->objects_public) {
        pthread_mutex_unlock(&t->mu);
        return FHSM_RV_USER_NOT_LOGGED_IN;
    }
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            uint8_t *cnt = NULL;
            fhsm_policy_attr_t *slot = tmpl_slot(&t->objects[i], which, &cnt);
            if (!slot) { pthread_mutex_unlock(&t->mu); return FHSM_RV_ARGUMENTS_BAD; }
            uint8_t cap = *io_count;
            *io_count = *cnt;
            if (!out) { pthread_mutex_unlock(&t->mu); return FHSM_RV_OK; }
            if (cap < *cnt) {
                pthread_mutex_unlock(&t->mu);
                return FHSM_RV_BUFFER_TOO_SMALL;
            }
            for (uint8_t k = 0; k < *cnt; ++k) out[k] = slot[k];
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_OK;
        }
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

/* The four policy counts, read together because they are read for one reason:
 * to ask whether this object carries any policy at all. A caller that wants
 * one of them wants to know about the other three too -- a key restricted by a
 * wrap template and not by an allowed-mechanisms list is still restricted.
 *
 * Counts, not presence. A count of zero with the matching FHSM_OBJF2_HAS_* bit
 * set is a policy that allows nothing; without the bit it is no policy at all.
 * The bit lives in flags2 and is read through fhsm_token_object_get_flags2. */
fhsm_rv_t fhsm_token_object_get_policy_counts(fhsm_token_t *t, uint32_t handle,
                                               uint8_t *out_allowed,
                                               uint8_t *out_wrap,
                                               uint8_t *out_unwrap,
                                               uint8_t *out_derive) {
    if (!t) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    if (!t->objects_loaded && !t->objects_public) {
        pthread_mutex_unlock(&t->mu);
        return FHSM_RV_USER_NOT_LOGGED_IN;
    }
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            if (out_allowed) *out_allowed = t->objects[i].allowed_count;
            if (out_wrap)    *out_wrap    = t->objects[i].wrap_count;
            if (out_unwrap)  *out_unwrap  = t->objects[i].unwrap_count;
            if (out_derive)  *out_derive  = t->objects[i].derive_count;
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_OK;
        }
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

fhsm_rv_t fhsm_token_object_set_label(fhsm_token_t *t, uint32_t handle,
                                       const char *label) {
    if (!t || !label) return FHSM_RV_ARGUMENTS_BAD;
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            if (!obj_may_change(t, &t->objects[i])) {
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            /* Bounded copy : at most FHSM_OBJ_LABEL_LEN - 1 chars +
             * NUL terminator. Pre-zero the buffer so the unused tail
             * does not leak whatever was there before. */
            fhsm_zeroize(t->objects[i].label, sizeof(t->objects[i].label));
            size_t n = strnlen(label, FHSM_OBJ_LABEL_LEN - 1);
            memcpy(t->objects[i].label, label, n);
            /* label is uint8_t[64] ; NUL terminator already present
             * thanks to the zeroize above. */
            fhsm_rv_t rv = obj_commit(t, &t->objects[i]);
            token_unlock(t);
            return rv;
        }
    }
    fhsm_rv_t miss = obj_missing(t);
    token_unlock(t);
    return miss;
}

fhsm_rv_t fhsm_token_object_set_id(fhsm_token_t *t, uint32_t handle,
                                    const uint8_t *id, size_t id_len) {
    if (!t) return FHSM_RV_ARGUMENTS_BAD;
    if (id_len > sizeof(((fhsm_object_t *)0)->id)) {
        return FHSM_RV_ATTRIBUTE_VALUE_INVALID;
    }
    if (id_len > 0 && !id) return FHSM_RV_ARGUMENTS_BAD;
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            if (!obj_may_change(t, &t->objects[i])) {
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            fhsm_zeroize(t->objects[i].id, sizeof(t->objects[i].id));
            if (id_len > 0) memcpy(t->objects[i].id, id, id_len);
            t->objects[i].id_len = (uint32_t)id_len;
            fhsm_rv_t rv = obj_commit(t, &t->objects[i]);
            token_unlock(t);
            return rv;
        }
    }
    fhsm_rv_t miss = obj_missing(t);
    token_unlock(t);
    return miss;
}

fhsm_rv_t fhsm_token_object_change_flags(fhsm_token_t *t, uint32_t handle,
                                          uint8_t set, uint8_t clear) {
    if (!t) return FHSM_RV_ARGUMENTS_BAD;
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            if (!obj_may_change(t, &t->objects[i])) {
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            fhsm_object_t *o = &t->objects[i];
            const uint8_t flags = (uint8_t)((o->flags & (uint8_t)~clear) | set);
            /* A pending object must stay fit for the section, which a
             * sensitive one is not (#45). */
            {
                const uint8_t was = o->flags;
                o->flags = flags;
                const int may = obj_may_change(t, o);
                o->flags = was;
                if (!may) {
                    token_unlock(t);
                    return FHSM_RV_USER_NOT_LOGGED_IN;
                }
            }
            /* A value that becomes sensitive moves to the secure heap. */
            {
                const uint8_t was = o->flags;
                o->flags = flags;
                fhsm_rv_t mr = obj_value_secure(o);
                if (mr != FHSM_RV_OK) {
                    o->flags = was;
                    token_unlock(t);
                    return mr;
                }
            }
            fhsm_rv_t rv = obj_commit(t, &t->objects[i]);
            token_unlock(t);
            return rv;
        }
    }
    fhsm_rv_t miss = obj_missing(t);
    token_unlock(t);
    return miss;
}

fhsm_rv_t fhsm_token_object_set_flags(fhsm_token_t *t, uint32_t handle,
                                       uint8_t flags) {
    return fhsm_token_object_change_flags(t, handle, flags, 0xFFu);
}

/* The second flags byte. Deliberately plainer than its sibling above: that
 * one has to migrate a value into the secure heap when CKA_SENSITIVE turns on,
 * because the guarantee has to follow the attribute. Nothing in FHSM_OBJF2_*
 * changes how the value is held -- these bits only refuse operations -- so the
 * setter stores and persists, and no more. */
fhsm_rv_t fhsm_token_object_get_flags2(fhsm_token_t *t, uint32_t handle,
                                        uint8_t *out_flags2) {
    if (!t || !out_flags2) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            *out_flags2 = t->objects[i].flags2;
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_OK;
        }
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

fhsm_rv_t fhsm_token_object_change_flags2(fhsm_token_t *t, uint32_t handle,
                                           uint8_t set, uint8_t clear) {
    if (!t) return FHSM_RV_ARGUMENTS_BAD;
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            if (!obj_may_change(t, &t->objects[i])) {
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            t->objects[i].flags2 =
                (uint8_t)((t->objects[i].flags2 & (uint8_t)~clear) | set);
            fhsm_rv_t rv = obj_commit(t, &t->objects[i]);
            token_unlock(t);
            return rv;
        }
    }
    fhsm_rv_t miss = obj_missing(t);
    token_unlock(t);
    return miss;
}

fhsm_rv_t fhsm_token_object_set_flags2(fhsm_token_t *t, uint32_t handle,
                                        uint8_t flags2) {
    return fhsm_token_object_change_flags2(t, handle, flags2, 0xFFu);
}

/* CKA_OBJECT_ID and CKA_KEY_GEN_MECHANISM, persisted by the v5 record. Same
 * shape as the flags setters: store, persist, and no more. */
fhsm_rv_t fhsm_token_object_set_object_id(fhsm_token_t *t, uint32_t handle,
                                          const uint8_t *oid, size_t oid_len) {
    if (!t || (oid_len && !oid)) return FHSM_RV_ARGUMENTS_BAD;
    if (oid_len > FHSM_OBJ_OBJECT_ID_MAX) return FHSM_RV_ATTRIBUTE_VALUE_INVALID;
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            if (!obj_may_change(t, &t->objects[i])) {
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            fhsm_object_t *o = &t->objects[i];
            memset(o->object_id, 0, sizeof o->object_id);
            if (oid_len) memcpy(o->object_id, oid, oid_len);
            o->object_id_len = (uint8_t)oid_len;
            fhsm_rv_t rv = obj_commit(t, &t->objects[i]);
            token_unlock(t);
            return rv;
        }
    }
    fhsm_rv_t miss = obj_missing(t);
    token_unlock(t);
    return miss;
}

fhsm_rv_t fhsm_token_object_set_cert_hash(fhsm_token_t *t, uint32_t handle,
                                          fhsm_obj_meta_t which,
                                          const uint8_t *h, size_t h_len) {
    if (!t || (h_len && !h)) return FHSM_RV_ARGUMENTS_BAD;
    if (which != FHSM_OBJ_META_HASH_SUBJECT_PUBKEY
        && which != FHSM_OBJ_META_HASH_ISSUER_PUBKEY) return FHSM_RV_ARGUMENTS_BAD;
    if (h_len > FHSM_OBJ_CERT_HASH_MAX) return FHSM_RV_ATTRIBUTE_VALUE_INVALID;
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            if (!obj_may_change(t, &t->objects[i])) {
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            fhsm_object_t *o = &t->objects[i];
            uint8_t *dst = (which == FHSM_OBJ_META_HASH_SUBJECT_PUBKEY)
                               ? o->hash_subj : o->hash_iss;
            memset(dst, 0, FHSM_OBJ_CERT_HASH_MAX);
            if (h_len) memcpy(dst, h, h_len);
            if (which == FHSM_OBJ_META_HASH_SUBJECT_PUBKEY) o->hash_subj_len = (uint8_t)h_len;
            else                                            o->hash_iss_len  = (uint8_t)h_len;
            fhsm_rv_t rv = obj_commit(t, &t->objects[i]);
            token_unlock(t);
            return rv;
        }
    }
    fhsm_rv_t miss = obj_missing(t);
    token_unlock(t);
    return miss;
}

fhsm_rv_t fhsm_token_object_set_keygen_mech(fhsm_token_t *t, uint32_t handle,
                                            uint32_t mechanism) {
    if (!t) return FHSM_RV_ARGUMENTS_BAD;
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            if (!obj_may_change(t, &t->objects[i])) {
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            t->objects[i].keygen_mech = mechanism;
            t->objects[i].keygen_set  = 1;
            fhsm_rv_t rv = obj_commit(t, &t->objects[i]);
            token_unlock(t);
            return rv;
        }
    }
    fhsm_rv_t miss = obj_missing(t);
    token_unlock(t);
    return miss;
}

fhsm_rv_t fhsm_token_object_get_keygen_mech(fhsm_token_t *t, uint32_t handle,
                                            uint32_t *out_mechanism, int *out_set) {
    if (!t || !out_mechanism || !out_set) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            *out_mechanism = t->objects[i].keygen_mech;
            *out_set       = t->objects[i].keygen_set ? 1 : 0;
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_OK;
        }
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

/* CKA_UNIQUE_ID (PKCS#11 v3.2 4.4.1): the token's serial number, and the
 * object's tag. Not stored, since both parts are: nothing to keep in step. An
 * object without a tag was written by an older build; its number in the file,
 * which no other object there has and which stays its own, serves. Eight
 * digits against twelve, so the two forms never meet. */
fhsm_rv_t fhsm_token_object_get_unique_id(fhsm_token_t *t, uint32_t handle,
                                          char out[FHSM_UNIQUE_ID_MAX]) {
    if (!t || !out) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    for (uint32_t i = 0; i < t->object_count; ++i) {
        const fhsm_object_t *o = &t->objects[i];
        if (o->handle != handle) continue;
        const uint8_t *g = o->obj_tag;
        if (tag_set(g))
            snprintf(out, FHSM_UNIQUE_ID_MAX, "%.63s-%02x%02x%02x%02x%02x%02x",
                     t->serial, g[0], g[1], g[2], g[3], g[4], g[5]);
        else
            snprintf(out, FHSM_UNIQUE_ID_MAX, "%.63s-%08x",
                     t->serial, (unsigned)o->sid);
        pthread_mutex_unlock(&t->mu);
        return FHSM_RV_OK;
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

fhsm_rv_t fhsm_token_object_next_iv_counter(fhsm_token_t *t, uint32_t handle,
                                            uint64_t max, uint64_t *out) {
    if (!t || !out) return FHSM_RV_ARGUMENTS_BAD;
    fhsm_rv_t rv = FHSM_RV_KEY_HANDLE_INVALID;
    pthread_mutex_lock(&t->mu);
    for (uint32_t i = 0; i < t->object_count; ++i) {
        fhsm_object_t *o = &t->objects[i];
        if (o->handle != handle) continue;
        /* UINT64_MAX is never given: the value after it would be zero. */
        if (o->iv_counter > max || o->iv_counter == UINT64_MAX) {
            rv = FHSM_RV_MECHANISM_PARAM_INVALID;
        } else {
            *out = o->iv_counter++;
            rv = FHSM_RV_OK;
        }
        break;
    }
    pthread_mutex_unlock(&t->mu);
    return rv;
}

/* The third flags byte. Same shape as the second: the bits change no
 * handling of the value, so the setter stores and persists, and no more. */
fhsm_rv_t fhsm_token_object_get_flags3(fhsm_token_t *t, uint32_t handle,
                                        uint8_t *out_flags3) {
    if (!t || !out_flags3) return FHSM_RV_ARGUMENTS_BAD;
    pthread_mutex_lock(&t->mu);
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            *out_flags3 = t->objects[i].flags3;
            pthread_mutex_unlock(&t->mu);
            return FHSM_RV_OK;
        }
    }
    pthread_mutex_unlock(&t->mu);
    return FHSM_RV_KEY_HANDLE_INVALID;
}

fhsm_rv_t fhsm_token_object_change_flags3(fhsm_token_t *t, uint32_t handle,
                                           uint8_t set, uint8_t clear) {
    if (!t) return FHSM_RV_ARGUMENTS_BAD;
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            fhsm_object_t *o = &t->objects[i];
            if (!obj_may_change(t, o)) {
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            /* Without a login the object must stay public: FHSM_OBJF3_PUBLIC
             * is CKA_PRIVATE, and a private object is the user's to make. */
            const uint8_t was = o->flags3;
            const uint8_t flags3 = (uint8_t)((was & (uint8_t)~clear) | set);
            /* FHSM_OBJF3_PENDING is the store's to set and clear. */
            o->flags3 = (uint8_t)((flags3 & ~FHSM_OBJF3_PENDING)
                                  | (was & FHSM_OBJF3_PENDING));
            if (!obj_may_change(t, o)) {
                o->flags3 = was;
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            fhsm_rv_t rv = obj_commit(t, o);
            token_unlock(t);
            return rv;
        }
    }
    fhsm_rv_t miss = obj_missing(t);
    token_unlock(t);
    return miss;
}

fhsm_rv_t fhsm_token_object_set_flags3(fhsm_token_t *t, uint32_t handle,
                                        uint8_t flags3) {
    return fhsm_token_object_change_flags3(t, handle, flags3, 0xFFu);
}

fhsm_rv_t fhsm_token_object_destroy(fhsm_token_t *t, uint32_t handle) {
    if (!t) return FHSM_RV_ARGUMENTS_BAD;
    fhsm_rv_t er = token_edit_begin(t, handle);
    if (er != FHSM_RV_OK) return er;
    for (uint32_t i = 0; i < t->object_count; ++i) {
        if (t->objects[i].handle == handle) {
            if (!obj_may_change(t, &t->objects[i])) {
                token_unlock(t);
                return FHSM_RV_USER_NOT_LOGGED_IN;
            }
            /* A session object is not in the file: nothing to write. */
            const int session = t->objects[i].owner_session != 0;
            if (obj_pending(&t->objects[i])) pending_forget(t, &t->objects[i]);
            obj_remove(t, i);
            fhsm_rv_t rv = FHSM_RV_OK;
            if (!session) { t->objects_dirty = 1; rv = write_atomic(t); }
            token_unlock(t);
            (void)fhsm_audit_event(FHSM_EV_OBJECT_DESTROY, -1, -1,
                                    t->logged_in, rv, FHSM_AUDIT_END);
            return rv;
        }
    }
    fhsm_rv_t miss = obj_missing(t);
    token_unlock(t);
    return miss;
}
