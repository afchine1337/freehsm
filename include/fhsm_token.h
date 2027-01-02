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
 * fhsm_token.h --- Encrypted token store (slot persistence).
 *
 *  One file per slot (slot0.tok, slot1.tok, ...). On-disk format is a
 *  compact fixed-layout binary : a 317-byte header followed by an
 *  optional AES-256-GCM-encrypted objects section. The full byte-level
 *  specification lives in docs/TOKEN_STORE_FORMAT.md (#108).
 *
 *  NOTE --- the Python POC used a JSON token layout ; the C TOE does
 *  NOT retain byte-level interop with POC token files (an earlier
 *  revision of this comment claimed otherwise). Migration from the POC
 *  is by re-importing objects, not by copying .tok files.
 *
 *  Authentication model:
 *    --- Two roles : Security Officer (SO) and User (USER), each with its
 *        own PBKDF2-wrapped DEK ("so_wrap" and "user_wrap" in the JSON).
 *    --- A successful SO C_SetPIN rotates the DEK (NIST SP 800-57 §5.4
 *        "rotate KEK on change of custodian"). USER C_SetPIN does NOT
 *        rotate.
 *    --- Failed login attempts increment per-role counter (failed_so /
 *        failed_user). After FHSM_PIN_MAX_FAILED, the role is locked
 *        (FHSM_RV_PIN_LOCKED). Between attempts, exponential throttle
 *        is enforced: an attempt inside the delay waits for its end
 *        (at most FHSM_PIN_THROTTLE_MAX_MS) before the PIN is examined.
 *
 *  Optional sealing backends:
 *    The DEK can be additionally sealed to a TPM 2.0 before being
 *    stored (companion file {path}.tpm, see fhsm_token_tpm.h). KMS /
 *    quorum sealing backends are roadmap items (#109 stream). The .tok
 *    format itself is unchanged by sealing.
 *
 *  On-disk layout (summary --- authoritative spec in
 *  docs/TOKEN_STORE_FORMAT.md):
 *
 *      [317-byte fixed header]
 *        magic "FHSM" | version | label | serial | pbkdf2_iter |
 *        salt_so | so_wrap (nonce + DEK ct + GCM tag) |
 *        salt_user | user_wrap | user_initialized |
 *        failed_so/user | throttle_so/user_until_ms
 *      [optional objects section]
 *        u32 ct_len | nonce[12] | AES-256-GCM ct | tag[16]
 *        (plaintext = u32 count | u32 next_handle | count x 5620-byte
 *         fixed records ; AAD = token serial)
 *
 * ========================================================================= */

#ifndef FHSM_TOKEN_H
#define FHSM_TOKEN_H

#include "fhsm_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handle. Lifetime managed by fhsm_token_load / fhsm_token_close. */
typedef struct fhsm_token_s fhsm_token_t;

/* fhsm_role_t is defined in fhsm_common.h (shared with audit / pkcs11). */

/* Open an existing token file. Returns FHSM_RV_TOKEN_NOT_PRESENT if the
 * file does not exist; the caller should then call fhsm_token_init()
 * to create a new one. */
fhsm_rv_t fhsm_token_load(const char *path, fhsm_token_t **out);

/* Initialize a fresh token. Generates a 256-bit DEK via fhsm_rng_bytes(),
 * wraps it under PBKDF2(so_pin) into so_wrap, writes the file
 * atomically (write to .tmp + rename). The token starts in a state
 * where USER has no PIN yet (failed_user is set to "uninitialized").
 * The SO must then call fhsm_token_init_user_pin() to enable user
 * login.
 */
fhsm_rv_t fhsm_token_init(const char *path,
                           const char *so_pin,
                           const char *label,
                           fhsm_token_t **out);

void fhsm_token_close(fhsm_token_t *t);

/* Authentication. Increments the failure counter on PIN mismatch and
 * returns FHSM_RV_PIN_INCORRECT. After FHSM_PIN_MAX_FAILED consecutive
 * failures returns FHSM_RV_PIN_LOCKED. Throttle (exponential backoff)
 * is enforced *before* the PBKDF2 derivation to make the side channel
 * useless for timing attacks. On success returns FHSM_RV_OK and the
 * unwrapped DEK is kept in the token's secure-heap arena until
 * fhsm_token_logout() / fhsm_token_close() is called.
 */
/* `pin` is ulPinLen bytes, NOT a C string. PKCS#11 never promised a
 * terminator: C_Login used to derive the KEK over strlen(pPin), which read
 * past the caller's buffer and refused the correct PIN whenever the byte
 * after it was not zero. Every caller that does hold a C string passes
 * strlen() explicitly, at the call site, where that fact is true. */
fhsm_rv_t fhsm_token_login(fhsm_token_t *t, fhsm_role_t role,
                            const char *pin, size_t pin_len);

/* Verify a PIN without logging in and without changing the login state.
 * Used by C_Login(CKU_CONTEXT_SPECIFIC) to re-authenticate the user for one
 * active operation on a key whose CKA_ALWAYS_AUTHENTICATE is set (PKCS#11
 * v3.2 §5.6). fhsm_token_login() cannot serve: it short-circuits with
 * FHSM_RV_USER_ALREADY_LOGGED_IN before examining the PIN.
 *
 * Same failure counters and throttle as fhsm_token_login, so this is not an
 * unthrottled PIN oracle; it waits out the throttle as login does. Returns
 * FHSM_RV_OK, FHSM_RV_PIN_INCORRECT or FHSM_RV_PIN_LOCKED. `pin` is pin_len bytes and is
 * not a C string, as everywhere else. */
fhsm_rv_t fhsm_token_verify_pin(fhsm_token_t *t, fhsm_role_t role,
                                 const char *pin, size_t pin_len);

/* End the current session: zeroize the in-memory DEK, increment audit
 * sequence number. The on-disk file is not touched. */
void fhsm_token_logout(fhsm_token_t *t);

/* Current per-token login role (shared by all sessions). #125. */
/* Per-token object-store capacity. Overridable via -DFHSM_MAX_OBJECTS ;
 * kept in the public header so unit tests track the implementation (#125). */
#ifndef FHSM_MAX_OBJECTS
#define FHSM_MAX_OBJECTS 1024
#endif

/* Largest object value the store holds (v2 records, #110). Here rather than in
 * fhsm_token.c because C_UnwrapKey refuses a blob whose plaintext could not be
 * stored before it allocates anything for it (#29). 2 MiB covers 1 MiB data
 * objects (test_large_objects) with headroom. */
#define FHSM_OBJ_VALUE_MAX  (2u * 1024u * 1024u)

fhsm_role_t fhsm_token_current_role(const fhsm_token_t *t);

/* Change `role`'s PIN, given the old one. Works whoever is logged in, and
 * when nobody is, and leaves the login state as it was. The DEK is wrapped
 * again under the new PIN and does not change. A wrong old PIN counts as a
 * failed attempt (FHSM_RV_PIN_INCORRECT, FHSM_RV_PIN_LOCKED); a token
 * without a user PIN answers CKR_USER_PIN_NOT_INITIALIZED. */
fhsm_rv_t fhsm_token_set_pin(fhsm_token_t *t,
                              fhsm_role_t role,
                              const char *old_pin,
                              const char *new_pin);

fhsm_rv_t fhsm_token_init_user_pin(fhsm_token_t *t, const char *user_pin);

/* Re-initialize the token (C_InitToken). All objects are destroyed,
 * the DEK is regenerated, both failure counters are cleared. The
 * caller MUST be the SO and the new SO PIN replaces the old one.
 */
fhsm_rv_t fhsm_token_reinit(fhsm_token_t *t,
                             const char *new_so_pin,
                             const char *label);

/* Token-info accessors --- read-only after login. */
const char *fhsm_token_label(const fhsm_token_t *t);
const char *fhsm_token_serial(const fhsm_token_t *t);
uint32_t    fhsm_token_failed_count(const fhsm_token_t *t, fhsm_role_t role);

/* Whether C_InitPIN has ever run on this token, i.e. whether a user PIN
 * exists. Persisted at byte 292 of the header. Exposed because C_GetTokenInfo
 * has to report CKF_USER_PIN_INITIALIZED and had no way to ask. */
int         fhsm_token_user_initialized(const fhsm_token_t *t);
int         fhsm_token_is_locked(const fhsm_token_t *t, fhsm_role_t role);
uint64_t    fhsm_token_throttle_remaining_ms(const fhsm_token_t *t, fhsm_role_t role);

/* ---------------------------------------------------------------------------
 * Object store API. Used by the PKCS#11 layer to back C_GenerateKey,
 * C_CreateObject, C_FindObjects, C_GetAttributeValue, C_DestroyObject.
 *
 * Objects are persisted as an AES-256-GCM-encrypted blob appended to the
 * token's .tok file. The blob is decrypted into memory at login time;
 * writes happen on every mutation (encrypted, atomic rename).
 * ----------------------------------------------------------------------- */

/* Add a new object to the store. Returns the freshly assigned opaque
 * handle in *out_handle. The caller passes the object's class
 * (CKO_SECRET_KEY, ...), key_type (CKK_AES, ...), label, key material
 * (or empty for non-key objects), and optional CKA_ID. flags carries
 * the CKA_PRIVATE / CKA_EXTRACTABLE bits.
 * Returns FHSM_RV_HOST_MEMORY if the store is full (FHSM_MAX_OBJECTS). */
fhsm_rv_t fhsm_token_object_add(fhsm_token_t *t,
                                 uint32_t cko_class,
                                 uint32_t ckk_type,
                                 const char *label,
                                 const uint8_t *value, size_t value_len,
                                 const uint8_t *id,    size_t id_len,
                                 uint8_t  flags,
                                 uint32_t *out_handle);

/* fhsm_token_object_add with the third flags byte the object is born with,
 * and its owner: 0 for a token object, or the session handle that owns a
 * session object, which is created as one and never written to the file.
 *
 * A token object needs the token logged in. A session object does not when
 * it is public -- FHSM_OBJF3_PUBLIC on a data object, secret key or private
 * key, or any public key or certificate -- since PKCS#11 v3.2 §5.6 gives a
 * public session read/write access to public session objects (#45). It is
 * then kept in memory through the first login, with its handle, and changed
 * or destroyed without one. A private object without a login is
 * FHSM_RV_USER_NOT_LOGGED_IN, as is any object on a token whose public view
 * could not be read, before a login. */
fhsm_rv_t fhsm_token_object_add_ex(fhsm_token_t *t,
                                    uint32_t cko_class,
                                    uint32_t ckk_type,
                                    const char *label,
                                    const uint8_t *value, size_t value_len,
                                    const uint8_t *id,    size_t id_len,
                                    uint8_t  flags,
                                    uint8_t  flags3,
                                    uint32_t owner_session,
                                    uint32_t *out_handle);

/* Lookup by handle. Returns FHSM_RV_KEY_HANDLE_INVALID if not found.
 * The output pointer references storage owned by the token; valid until
 * the next mutation. The caller must NOT free it. */
fhsm_rv_t fhsm_token_object_get(fhsm_token_t *t, uint32_t handle,
                                 const uint8_t **value, size_t *value_len,
                                 uint32_t *out_class, uint32_t *out_key_type);

/* Find objects matching the optional class/label filter. NULL filters
 * are wildcards. Returns up to `cap` handles in `handles_out` and the
 * total count in `*count_out`. Out-of-bounds matches are silently
 * truncated to `cap`. */
fhsm_rv_t fhsm_token_object_find(fhsm_token_t *t,
                                  const uint32_t *opt_class,
                                  const char     *opt_label,
                                  uint32_t *handles_out, size_t cap,
                                  size_t *count_out);

/* Attribute accessors. Used by C_GetAttributeValue to fill the parts of
 * CK_ATTRIBUTE templates that don't fit through fhsm_token_object_get.
 * Return FHSM_RV_KEY_HANDLE_INVALID if the handle is unknown. The
 * pointers reference a per-thread copy taken under the token mutex, valid
 * until the same getter is next called on the same thread; the caller must
 * not free. They used to point into the object array itself, read after the
 * mutex was released -- where a concurrent C_SetAttributeValue tore the label
 * and a destroy's compaction moved another object's into the slot
 * (#111-prep, tests/test_concurrency_store --attrs). */
fhsm_rv_t fhsm_token_object_get_label(fhsm_token_t *t, uint32_t handle,
                                       const char **out, size_t *out_len);
/* Which of the in-memory metadata attributes to read. */
typedef enum {
    FHSM_OBJ_META_START_DATE = 0,
    FHSM_OBJ_META_END_DATE   = 1,
    FHSM_OBJ_META_APPLICATION = 2,
    FHSM_OBJ_META_OBJECT_ID   = 3,
    FHSM_OBJ_META_HASH_SUBJECT_PUBKEY = 4,
    FHSM_OBJ_META_HASH_ISSUER_PUBKEY  = 5
} fhsm_obj_meta_t;

/* CKA_START_DATE / CKA_END_DATE / CKA_APPLICATION. NOT persisted: the object
 * blob has no field for them yet, so the PKCS#11 layer only accepts them on
 * session objects. Pass NULL for a component to leave it unchanged. */
fhsm_rv_t fhsm_token_object_set_meta(fhsm_token_t *t, uint32_t handle,
                                     const uint8_t *start, size_t start_len,
                                     const uint8_t *end,   size_t end_len,
                                     const uint8_t *app,   size_t app_len);
fhsm_rv_t fhsm_token_object_get_meta(fhsm_token_t *t, uint32_t handle,
                                     fhsm_obj_meta_t which,
                                     const uint8_t **out, size_t *out_len);

/* CKA_OBJECT_ID of a data object (PKCS#11 v3.2 Table 20): the DER encoding of
 * an object identifier, at most FHSM_OBJ_OBJECT_ID_MAX bytes. Persisted by the
 * v5 record. Read with fhsm_token_object_get_meta(FHSM_OBJ_META_OBJECT_ID);
 * empty when never set, which is the attribute's default. */
#define FHSM_OBJ_OBJECT_ID_MAX 64u
fhsm_rv_t fhsm_token_object_set_object_id(fhsm_token_t *t, uint32_t handle,
                                          const uint8_t *oid, size_t oid_len);

/* CKA_HASH_OF_SUBJECT_PUBLIC_KEY and CKA_HASH_OF_ISSUER_PUBLIC_KEY of a
 * certificate, at most FHSM_OBJ_CERT_HASH_MAX bytes each, stored as given.
 * Persisted by the v5 record. `which` is FHSM_OBJ_META_HASH_SUBJECT_PUBKEY or
 * FHSM_OBJ_META_HASH_ISSUER_PUBKEY; read with fhsm_token_object_get_meta.
 * Empty when never set, the attributes' default. */
#define FHSM_OBJ_CERT_HASH_MAX 64u
fhsm_rv_t fhsm_token_object_set_cert_hash(fhsm_token_t *t, uint32_t handle,
                                          fhsm_obj_meta_t which,
                                          const uint8_t *h, size_t h_len);

/* CKA_KEY_GEN_MECHANISM: the mechanism that generated the key, recorded by
 * C_GenerateKey and C_GenerateKeyPair. Persisted by the v5 record. *out_set
 * is 0 for a key that was not generated here, and for one stored before the
 * v5 record, whose mechanism was never written down: the PKCS#11 layer
 * answers CK_UNAVAILABLE_INFORMATION for both. */
fhsm_rv_t fhsm_token_object_set_keygen_mech(fhsm_token_t *t, uint32_t handle,
                                            uint32_t mechanism);
fhsm_rv_t fhsm_token_object_get_keygen_mech(fhsm_token_t *t, uint32_t handle,
                                            uint32_t *out_mechanism, int *out_set);

/* CKA_UNIQUE_ID of an object, NUL-terminated: the token's serial number and
 * the random tag the object was given when it was made. It does not change
 * while the object exists, across processes and logins included; a copy has
 * its own. */
#define FHSM_UNIQUE_ID_MAX 80u   /* 63 + '-' + 12 + NUL, rounded up */
fhsm_rv_t fhsm_token_object_get_unique_id(fhsm_token_t *t, uint32_t handle,
                                          char out[FHSM_UNIQUE_ID_MAX]);

/* The next value of a key's IV counter, for CKG_GENERATE_COUNTER and
 * CKG_GENERATE_COUNTER_XOR: 0, then 1, and never the same one twice while this
 * process has the token open, whatever the session or the operation. It is in
 * memory only: another process, or this one after C_Finalize, starts again at
 * zero. FHSM_RV_MECHANISM_PARAM_INVALID, and no value used, when the next one
 * is above `max`. */
fhsm_rv_t fhsm_token_object_next_iv_counter(fhsm_token_t *t, uint32_t handle,
                                            uint64_t max, uint64_t *out);

fhsm_rv_t fhsm_token_object_get_id(fhsm_token_t *t, uint32_t handle,
                                    const uint8_t **out, size_t *out_len);

/* Object flags stored on disk (1 byte). */
#define FHSM_OBJF_SENSITIVE     0x01
#define FHSM_OBJF_EXTRACTABLE   0x02
#define FHSM_OBJF_UNMODIFIABLE  0x04   /* CKA_MODIFIABLE=FALSE persisted */
#define FHSM_OBJF_UNDESTROYABLE 0x08   /* CKA_DESTROYABLE=FALSE persisted */
/* CKA_LOCAL (PKCS#11 v3.2 §4.9) : TRUE only for a key generated on the token
 * by C_GenerateKey / C_GenerateKeyPair. FALSE for anything created by
 * C_CreateObject, C_UnwrapKey, C_DeriveKey or (de)encapsulation. This was
 * previously hard-coded TRUE in C_GetAttributeValue, so an *imported* key
 * claimed to have been generated on the token and never to have existed
 * outside it -- a false statement about key provenance, which is exactly what
 * CKA_LOCAL exists to attest (#125). */
#define FHSM_OBJF_LOCAL         0x10
/* CKA_ALWAYS_AUTHENTICATE : was hard-coded FALSE, so setting it at keygen
 * silently did nothing (#125). */
#define FHSM_OBJF_ALWAYS_AUTH   0x20
/* CKA_TRUSTED (PKCS#11 v3.2 §4.6) : may only be set to TRUE by the SO. It
 * gates CKA_WRAP_WITH_TRUSTED -- a key marked WRAP_WITH_TRUSTED may only be
 * wrapped by a wrapping key that is CKA_TRUSTED. If an application could
 * declare its own key trusted, that control would be worthless (the classic
 * Tookan-style key-export escape). Previously the module accepted
 * CKA_TRUSTED=TRUE from any session and then reported it back as a hard-coded
 * FALSE, so the attribute was both unenforced and unreadable (#125). */
#define FHSM_OBJF_TRUSTED       0x40
/* CKA_UNWRAP_TEMPLATE (§4.9) present on this key and requiring that keys
 * unwrapped with it be CKA_SENSITIVE. This is the spec's answer to Tookan
 * §3.3: the module cannot tell an attacker's CKA_SENSITIVE=FALSE downgrade
 * from a non-sensitive key being legitimately re-imported (RFC 3394 carries no
 * attributes), but the *wrapping key's owner* knows what that key wraps and
 * can say so up front. §4.9: the user template is applied "as if the object
 * has already been created", so the one-way CKA_SENSITIVE rule (FALSE->TRUE
 * only) makes a downgrade CKR_ATTRIBUTE_READ_ONLY.
 *
 * NOTE: this is the last bit of the flags byte. A further per-object boolean
 * needs a wider field; the v3 record (#125) exists now, so that is a matter of
 * spending a byte in it rather than a format change. */
#define FHSM_OBJF_UNWRAP_SENS   0x80

/* Second per-object flags byte. The note above was right that the first one
 * was full and that the v3 record could spend a byte: it ends with a pad byte
 * at offset 203, written zero and never read. This is that byte.
 *
 * The bits are NEGATIVE -- set means restricted -- so that zero means
 * permitted. That is the spec default for a KEM key and it is also what every
 * record written before 2026-09-19 already says, so v1, v2 and older v3
 * records keep their meaning without a migration. Backward compatibility here
 * is a consequence of the polarity rather than something added afterwards.
 *
 * CKA_ENCAPSULATE (§5.14.7) and CKA_DECAPSULATE (§5.14.8) were accepted in a
 * C_GenerateKeyPair template, silently dropped, and then contradicted by the
 * operation succeeding. C_GenerateKey had rejected them on a symmetric
 * template since #125, with a comment calling that better than ignoring them
 * -- the rule existed and was wired to the path where the attributes are
 * meaningless, not to the one where they mean something. */
#define FHSM_OBJF2_NO_ENCAPSULATE 0x01
#define FHSM_OBJF2_NO_DECAPSULATE 0x02
/* CKA_COPYABLE = FALSE (§4.4 : C_CopyObject must answer CKR_ACTION_PROHIBITED).
 * The attribute was accepted in a creation template, dropped, and reported
 * back as a hard-coded TRUE -- the same shape as CKA_LOCAL before #125 and
 * CKA_ALWAYS_AUTHENTICATE before 2026-09-17. Negative like its neighbours, so
 * an object written before this bit existed is copyable, which is the
 * default. */
#define FHSM_OBJF2_NOT_COPYABLE   0x04

/* Presence of the four policy attributes carried by the v4 record.
 *
 * These are presence bits, not restriction bits, and they are here rather than
 * derived from a count because a count of zero has two meanings. An absent
 * CKA_ALLOWED_MECHANISMS permits every mechanism; one set to the empty list
 * permits none, and pkcs11-check sends that case deliberately. Both store a
 * count of zero, so the count cannot be asked which one it is -- the same
 * problem CKA_START_DATE solved with an explicit length byte.
 *
 * The polarity still holds: a set bit means a restriction exists, a clear bit
 * means none, and a record written before these bits existed carries zero,
 * which is no policy. That is what those records mean. */
#define FHSM_OBJF2_HAS_ALLOWED_MECH 0x08
#define FHSM_OBJF2_HAS_WRAP_TMPL    0x10
#define FHSM_OBJF2_HAS_UNWRAP_TMPL  0x20
#define FHSM_OBJF2_HAS_DERIVE_TMPL  0x40

/* CKA_WRAP_WITH_TRUSTED = TRUE (§4.9): this key may only be wrapped by a
 * wrapping key that is CKA_TRUSTED. FHSM_OBJF_TRUSTED, which this gates, has
 * carried that sentence in its own comment since #125 -- beside an enforcement
 * that was never written. The attribute was accepted in a creation template,
 * dropped, and reported back as a hard-coded FALSE, which is the shape
 * CKA_ALWAYS_AUTHENTICATE, CKA_ENCAPSULATE and CKA_COPYABLE each arrived in
 * before it.
 *
 * Negative like its neighbours: set means restricted, so a record written
 * before this bit existed says FALSE, which is the spec default and what those
 * records mean.
 *
 * This is the last free bit of the second flags byte. The next per-object
 * boolean needs a third byte, and the v4 record has room for one -- but that
 * is a format change and should be taken as one rather than discovered when
 * the bit is wanted. */
#define FHSM_OBJF2_WRAP_WITH_TRUSTED 0x80

/* Read / write the second flags byte. Separate accessors rather than a wider
 * type on the existing pair: every current caller of the first byte keeps
 * compiling unchanged, and a caller that has not been taught about the second
 * cannot silently drop it by passing the old width. */
fhsm_rv_t fhsm_token_object_get_flags2(fhsm_token_t *t, uint32_t handle,
                                        uint8_t *out_flags2);
fhsm_rv_t fhsm_token_object_set_flags2(fhsm_token_t *t, uint32_t handle,
                                        uint8_t flags2);

/* Third flags byte, at offset 118 of the v4 record -- a byte every writer
 * since v2 has emitted as zero and no reader looked at. A build that predates
 * it reads a record carrying it as if the bits were clear and, on its next
 * write, clears them; each bit below is chosen so that "clear" is the
 * behaviour the module had before the bit existed.
 *
 * FHSM_OBJF3_ED_CURVE_NAME: the Edwards key was created with CKA_EC_PARAMS
 * as the RFC 8032 curveName PrintableString ("edwards25519" / "edwards448")
 * rather than the RFC 8410 OID. PKCS#11 v3.2 tells the two profiles apart by
 * that encoding, and CKM_EDDSA's parameter rules differ between them: on an
 * RFC 8032 edwards448 key the CK_EDDSA_PARAMS block is required, on an
 * RFC 8410 id-Ed448 key a NULL parameter is pure Ed448. CKA_EC_PARAMS is read
 * back in the form it was given. Clear: the OID form, which is what every key
 * made before this bit was reported as. */
#define FHSM_OBJF3_ED_CURVE_NAME 0x01

/* What the key has been, which its other flags cannot say. CKA_ALWAYS_SENSITIVE
 * and CKA_NEVER_EXTRACTABLE are history: CKA_SENSITIVE only ever turns on and
 * CKA_EXTRACTABLE only ever turns off, so today's value hides yesterday's.
 *
 * Set rather than clear for the negative answer, so that a record written
 * before these bits reads as it always did, from the current flags. Set by
 * fhsm_token_object_add from the flags a key is born with, and by the creation
 * paths whose key was outside the token or comes from a key that was. */
#define FHSM_OBJF3_WAS_NOT_SENSITIVE 0x02
#define FHSM_OBJF3_WAS_EXTRACTABLE   0x04

/* A data object with CKA_PRIVATE=FALSE. The default is TRUE for every class
 * but public keys and certificates (PKCS#11 v3.2 §4.4 leaves it to the
 * token). Honoured on data objects only, and ignored on any other class.
 * Clear: the default, which is what every object made before this bit
 * reported.
 *
 * Data objects only, and only in this direction, because of the rule
 * docs/TOKEN_STORE_FORMAT.md sets for this byte: no bit may carry a
 * restriction a build that predates it would silently lift. Such a build
 * reads the bit as clear and clears it at its next write, which makes a
 * public data object private again: stricter, not looser. A public key or
 * certificate made private would have gone the other way, so CKA_PRIVATE=TRUE
 * on those classes is not recorded; it would need a v5 record.
 *
 * Since 2.8.0 the bit also marks a secret key created with CKA_PRIVATE=FALSE
 * (#37 K1). That one is a loosening, and an older build that ignored it
 * would be stricter; but no older build reads a v5 record at all, which is
 * what makes it safe to give the bit to a class that never had it. The old
 * name is kept for tests/make_v4_fixture.c, which builds against v2.7.0.
 *
 * Since 2.9.0 it also marks a private key created with CKA_PRIVATE=FALSE
 * (#45), on the same footing. Such a key is never written to the public
 * section: its value is a private key, and it is seen after a login. */
#define FHSM_OBJF3_PUBLIC            0x08
#define FHSM_OBJF3_DATA_PUBLIC       FHSM_OBJF3_PUBLIC

/* A secret key or certificate without its CKA_CHECK_VALUE: made with an empty
 * one in its template, or one C_SetAttributeValue destroyed (PKCS#11 v3.2
 * §4.11). The value itself is not stored; it is computed when read. Clear:
 * the object has one, if its type has a rule for it.
 *
 * On the line the byte keeps: a build that predates the bit has no
 * CKA_CHECK_VALUE at all, and the value is no secret -- §4.11 has it that
 * it "should not be usable to obtain any part of the key value". (2.10.0) */
#define FHSM_OBJF3_NO_CHECK_VALUE    0x10

/* CKA_SIGN_RECOVER of a private key and CKA_VERIFY_RECOVER of a public key,
 * TRUE (2.10.0). Clear: FALSE, what every key reported before. A build that
 * predates the bits clears them, and the key can no longer sign or verify
 * with recovery: a permission lost, never one gained. */
#define FHSM_OBJF3_SIGN_RECOVER      0x20
#define FHSM_OBJF3_VERIFY_RECOVER    0x40

/* A public token object made without a login (#45, 2.10.0). It is held in
 * clear in the public section until a login takes it into the encrypted store
 * and clears the bit, so the bit is never set in the blob. Without the DEK,
 * the token objects carrying it are the only ones a session may change or
 * destroy: a change to any other would be recorded in the unauthenticated
 * section only.
 *
 * A build that predates the bit shows these objects before a login, from the
 * section, and loses them at its next login: they are not in the blob it
 * loads, and its next write drops them from the section. */
#define FHSM_OBJF3_PENDING           0x80

fhsm_rv_t fhsm_token_object_get_flags3(fhsm_token_t *t, uint32_t handle,
                                        uint8_t *out_flags3);
fhsm_rv_t fhsm_token_object_set_flags3(fhsm_token_t *t, uint32_t handle,
                                        uint8_t flags3);

/* What a v4 record can hold, per object. Measured against pkcs11-check 0.2.0
 * rather than chosen: the corpus sends one mechanism and at most two template
 * entries, and the longest value in a template is a 41-byte CKA_LABEL. These
 * are in the header because a caller has to know the limit before it calls --
 * a cap discoverable only by being refused is a cap met in production. */
#define FHSM_POLICY_MECH_MAX     8u    /* CKA_ALLOWED_MECHANISMS entries */
#define FHSM_POLICY_ATTR_MAX     4u    /* entries per nested template */
#define FHSM_POLICY_VALUE_MAX    48u   /* bytes of value per template entry */

/* One entry of a nested policy template.
 *
 * `kind` is recorded rather than derived. The three value shapes cannot be
 * told apart from the bytes -- a one-byte CK_BBOOL and the first byte of a
 * one-character label are the same octet -- and deriving it from the attribute
 * number would make the store's reading of a stored value depend on a table
 * that changes over releases. The PKCS#11 layer knows which shape it was
 * handed, because it still has the caller's CK_ATTRIBUTE; it says so once,
 * here, and the store never has to guess. */
#define FHSM_POLICY_KIND_NONE   0u
#define FHSM_POLICY_KIND_BOOL   1u    /* value[0] is a CK_BBOOL */
#define FHSM_POLICY_KIND_ULONG  2u    /* value[0..7] is a u64 little-endian */
#define FHSM_POLICY_KIND_BYTES  3u    /* value[0..len-1] */
typedef struct {
    uint32_t type;                    /* the CKA_ attribute constrained */
    uint8_t  kind;                    /* FHSM_POLICY_KIND_* */
    uint8_t  len;                     /* significant bytes of value */
    uint8_t  value[FHSM_POLICY_VALUE_MAX];
} fhsm_policy_attr_t;

/* Which of the three nested templates. */
typedef enum {
    FHSM_TMPL_WRAP   = 0,
    FHSM_TMPL_UNWRAP = 1,
    FHSM_TMPL_DERIVE = 2
} fhsm_tmpl_which_t;

/* Store / read one nested template. Setting marks it present, count 0
 * included. A count above FHSM_POLICY_ATTR_MAX, or an entry whose len exceeds
 * FHSM_POLICY_VALUE_MAX, is FHSM_RV_ATTRIBUTE_VALUE_INVALID -- never a
 * truncation, for the same reason as the mechanism list: a policy silently cut
 * short is a restriction the caller believes is there and is not.
 *
 * For get, *io_count is capacity in, stored count out; `out` NULL is a size
 * query. Presence is FHSM_OBJF2_HAS_*_TMPL in flags2, never the count. */
fhsm_rv_t fhsm_token_object_set_tmpl(fhsm_token_t *t, uint32_t handle,
                                      fhsm_tmpl_which_t which,
                                      const fhsm_policy_attr_t *a,
                                      uint8_t count);
fhsm_rv_t fhsm_token_object_get_tmpl(fhsm_token_t *t, uint32_t handle,
                                      fhsm_tmpl_which_t which,
                                      fhsm_policy_attr_t *out,
                                      uint8_t *io_count);

/* CKA_ALLOWED_MECHANISMS. Setting marks the attribute present, count 0
 * included: an empty list allows nothing and is a real answer. A count above
 * the cap is FHSM_RV_ATTRIBUTE_VALUE_INVALID, never a truncation. */
fhsm_rv_t fhsm_token_object_set_allowed_mechs(fhsm_token_t *t, uint32_t handle,
                                               const uint32_t *mechs,
                                               uint8_t count);
/* *io_count is capacity in, stored count out. `out` NULL is a size query.
 * FHSM_RV_BUFFER_TOO_SMALL when the capacity is short, count still written. */
fhsm_rv_t fhsm_token_object_get_allowed_mechs(fhsm_token_t *t, uint32_t handle,
                                               uint32_t *out, uint8_t *io_count);
/* FHSM_RV_OK if permitted, FHSM_RV_MECHANISM_INVALID if not. An object with no
 * CKA_ALLOWED_MECHANISMS permits everything; an unknown handle answers OK and
 * leaves the handle error to the caller that is about to look it up. */
fhsm_rv_t fhsm_token_object_mech_allowed(fhsm_token_t *t, uint32_t handle,
                                          uint32_t mech);

/* The four policy counts carried by the v4 record, read together. Any out
 * pointer may be NULL. A zero count means "allows nothing" when the matching
 * FHSM_OBJF2_HAS_* bit is set in flags2, and "no policy" when it is not --
 * the count alone cannot say which. */
fhsm_rv_t fhsm_token_object_get_policy_counts(fhsm_token_t *t, uint32_t handle,
                                               uint8_t *out_allowed,
                                               uint8_t *out_wrap,
                                               uint8_t *out_unwrap,
                                               uint8_t *out_derive);

/* Read the object's flags byte (FHSM_OBJF_SENSITIVE | EXTRACTABLE).
 * Returns FHSM_RV_KEY_HANDLE_INVALID if the handle is unknown. */
fhsm_rv_t fhsm_token_object_get_flags(fhsm_token_t *t, uint32_t handle,
                                       uint8_t *out_flags);
fhsm_rv_t fhsm_token_object_is_token(fhsm_token_t *t, uint32_t handle,
                                     int *out_is_token);

/* Mutation accessors used by C_SetAttributeValue and C_CopyObject
 * (added in v1.3.0 in response to Denis Mingulov's pkcs11-check
 * Finding 2 ; the v1.2.2 release wired three of the five missing
 * function-list slots and deferred C_CopyObject + C_SetAttributeValue
 * to v1.3.0 pending the underlying token-level mutation primitives).
 *
 * Each setter requires the token to be in the logged-in state and
 * persists the change atomically to disk before returning (same model
 * as fhsm_token_object_destroy). A public session object is the exception:
 * it is changed without a login and nothing is written, as it is not in the
 * file (#45); a change that would make it private is refused without a
 * login. The caller is responsible for
 * enforcing PKCS#11's one-way state transitions on CKA_SENSITIVE and
 * CKA_EXTRACTABLE before calling set_flags ; this layer accepts the
 * new flags byte unconditionally. */
fhsm_rv_t fhsm_token_object_set_label(fhsm_token_t *t, uint32_t handle,
                                       const char *label);
/* Change bits of a flags byte and leave the others as the token has them now.
 * The set_flags functions write the whole byte: a caller that read it earlier
 * would put back what another process has changed since. Those are for an
 * object just created; an existing one is changed through these. */
fhsm_rv_t fhsm_token_object_change_flags(fhsm_token_t *t, uint32_t handle,
                                          uint8_t set, uint8_t clear);
fhsm_rv_t fhsm_token_object_change_flags2(fhsm_token_t *t, uint32_t handle,
                                           uint8_t set, uint8_t clear);
fhsm_rv_t fhsm_token_object_change_flags3(fhsm_token_t *t, uint32_t handle,
                                           uint8_t set, uint8_t clear);
fhsm_rv_t fhsm_token_object_set_id(fhsm_token_t *t, uint32_t handle,
                                    const uint8_t *id, size_t id_len);
fhsm_rv_t fhsm_token_object_set_flags(fhsm_token_t *t, uint32_t handle,
                                       uint8_t flags);

/* Destroy an object by handle. The slot is marked free and the on-disk
 * blob is rewritten. Returns FHSM_RV_KEY_HANDLE_INVALID if not found. */
fhsm_rv_t fhsm_token_object_destroy(fhsm_token_t *t, uint32_t handle);

/* Mark an object as a session object owned by `owner_session` (non-zero) :
 * not persisted, destroyed on session close. #125. */
fhsm_rv_t fhsm_token_object_mark_session(fhsm_token_t *t, uint32_t handle,
                                         uint32_t owner_session);

/* Per-object usage flags (CKA_ENCRYPT/... bits, 0x80 = explicit). #125. */
fhsm_rv_t fhsm_token_object_set_usage(fhsm_token_t *t, uint32_t handle, uint8_t usage_flags);
fhsm_rv_t fhsm_token_object_get_usage(fhsm_token_t *t, uint32_t handle, uint8_t *out);
/* Take the usages in `clear` away from an object, and leave its others as the
 * token has them now, which another process may have changed since they were
 * read here. An object without explicit usage starts from `possible`. */
fhsm_rv_t fhsm_token_object_clear_usage(fhsm_token_t *t, uint32_t handle,
                                        uint8_t possible, uint8_t clear);

/* Destroy all session objects owned by `owner_session`. #125. */
fhsm_rv_t fhsm_token_destroy_session_objects(fhsm_token_t *t,
                                             uint32_t owner_session);

#ifdef __cplusplus
}
#endif

#endif /* FHSM_TOKEN_H */
