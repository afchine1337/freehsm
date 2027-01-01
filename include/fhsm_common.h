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
 * fhsm_common.h --- Types, error codes, build-time configuration.
 *
 * FreeHSM C natif --- module cryptographique FIPS 140-3 / CC EAL4+ candidate.
 * ===========================================================================
 *
 *  This header is part of the security perimeter (TOE boundary). Every
 *  translation unit of the cryptographic module includes it as its first
 *  non-standard include. It is intentionally kept dependency-free
 *  (only <stddef.h> / <stdint.h> from the C11 freestanding subset) so the
 *  evaluator can prove that no host-OS API leaks into the security-relevant
 *  call graph.
 *
 *  Naming convention:
 *    --- All public symbols are prefixed `fhsm_` (function), `FHSM_` (macro),
 *        or `fhsm_*_t` (typedef).
 *    --- All return codes use the `fhsm_rv_t` enum below (no bare ints).
 *    --- Buffers are passed as (pointer, length) pairs; output length is
 *        always returned via an in-out length pointer (PKCS#11 convention).
 *
 *  Threading model:
 *    The module is reentrant. The single mutable global is the
 *    cryptographic-module state machine (`fhsm_module_state`), protected
 *    by a single global mutex declared in `fhsm_state.c`. All other state
 *    is per-session and lives on the caller's stack or in heap arenas
 *    allocated through `fhsm_secure_malloc`.
 *
 *  Memory model:
 *    Sensitive material (DEKs, PINs, private keys, session-key
 *    intermediate values, KAT plaintexts) MUST be allocated through
 *    `fhsm_secure_malloc` / `fhsm_secure_free` (OpenSSL secure heap
 *    `OPENSSL_secure_malloc`). Buffers freed through these wrappers are
 *    automatically zeroized before return to the allocator. See §3 of
 *    docs/FIPS_140_3.md ("Cryptographic Module Specification").
 * ========================================================================= */

#ifndef FHSM_COMMON_H
#define FHSM_COMMON_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------------------------------------------------------------------------
 * Version --- bumped manually on every cryptographic-module release.
 * The version is part of the module identity: it is what CK_INFO reports,
 * what dist/refs/ pins, and what release.yml refuses to tag when it and the
 * tag disagree. Under FIPS 140-3 / CC a change here would invalidate a
 * certificate; this module holds none, so what it
 * actually invalidates is the reproducibility reference for the previous
 * version --- which is why the baseline is taken after this bump, never
 * before.
 * ----------------------------------------------------------------------- */
/* MINOR, not PATCH, for the second time and for the same reason.
 *
 * 2.1.0 was argued here as MINOR because CKM_AES_KEY_WRAP and
 * CKM_AES_KEY_WRAP_KWP began reporting CKF_ENCRYPT|CKF_DECRYPT through
 * C_GetMechanismInfo (#14): a capability an application can observe was
 * added, even though the release was mostly defect repair.
 *
 * 2.2.0 is the same shape. C_SignFinal and C_VerifyFinal answered
 * CKR_MECHANISM_INVALID for every asymmetric mechanism and now complete the
 * operation; C_CreateObject answered CKR_TEMPLATE_INCOMPLETE for an RSA
 * private key given as components and now imports it. Both are observable.
 *
 * It carries a security fix as well, which is an argument for PATCH --- a
 * patch release is taken without deliberation and a minor one is not. The
 * rule above wins anyway: a version number that under-states what changed
 * costs more than one that makes a reader pause. The release notes say the
 * security fix is self-contained and the rest is additive, which is the
 * honest way to have both.
 *
 * 2.3.0, MINOR a third time and without the tension: no security fix. The
 * PKI tools gain algorithms and a window, and calls answer differently in the
 * direction PKCS#11 v3.2 asks -- C_OpenSession without CKF_SERIAL_SESSION,
 * one role's C_Login over the other's, a parameter block on Ed25519.
 *
 * 2.3.1, PATCH: two defects corrected and the build fixed off x86, nothing
 * added. Calls answer differently only where they answered wrongly -- a
 * non-extractable key's value, an imported key's CKA_SENSITIVE and
 * CKA_EXTRACTABLE.
 *
 * 2.4.0, MINOR: a new tool and a new window tab, the HashML-DSA mechanisms,
 * and calls that answer differently in the direction PKCS#11 v3.2 and
 * FIPS 204 ask -- a PQC import without CKA_PARAMETER_SET, a context string
 * over 255 bytes, CKM_ML_DSA with a key of another type, CKM_EDDSA without
 * a parameter on an edwards448 key.
 *
 * 2.5.0, MINOR: the HashSLH-DSA mechanisms and multipart AES-CMAC and
 * AES-GMAC are new, and one answer changes for every caller that meets it --
 * a curve the module does not take is CKR_CURVE_NOT_SUPPORTED, no longer
 * CKR_ATTRIBUTE_VALUE_INVALID. The fixes (SLH-DSA key import, ECDSA
 * verification at the point at infinity, generic-secret lengths,
 * CKA_COPYABLE) would make a patch on their own; together with the rest they
 * ride in the minor.
 *
 * 2.5.1, PATCH: security fixes, nothing added. A wrong PIN no longer touches
 * the object store, C_InitToken on an initialized token takes its SO PIN, and
 * a PIN attempt inside the throttle waits instead of failing. Calls answer
 * differently only where they answered wrongly.
 *
 * 2.6.0, MINOR: the token file gains a public section, so public objects
 * are found and read before a login; three attributes become settable. A
 * public session that got CKR_USER_NOT_LOGGED_IN from C_FindObjectsInit now
 * gets its public objects, and C_InitToken answers CKR_SESSION_EXISTS with
 * a session open -- answers that change for callers that meet them.
 *
 * 2.6.1, PATCH: a security fix (C_WrapKey on unextractable keys) and
 * conformance fixes found by pkcs11-check 0.3.0. Calls answer differently
 * only where they answered against PKCS#11 v3.2: a classical public key's
 * CKA_VALUE, the CKA_EXTRACTABLE default of unwrapped and encapsulated keys,
 * private handles after a logout. Two audit event values are appended.
 *
 * 2.7.0, MINOR: a security fix (private data objects readable without a
 * login) and conformance fixes. A data object's CKA_PRIVATE is the
 * template's; CKA_PRIVATE=FALSE on a data object is a new capability, and
 * CKA_PUBLIC_EXPONENT is honoured. Many calls answer differently where they
 * answered CKR_OK for a template they did not follow -- RSA without
 * CKA_MODULUS_BITS, EC without CKA_EC_PARAMS, a private key asked not
 * sensitive -- or with the wrong error; searches match every attribute. A
 * caller that relied on those answers meets new ones, hence the minor.
 *
 * 2.8.0, MINOR: no security fix. The token file moves to v5, one way: a
 * token 2.8.0 has written cannot be used by 2.7.0. A secret key asked
 * CKA_PRIVATE=FALSE is now public, key usages follow the key type, HMAC
 * takes only generic and HMAC keys, and many refusals carry another return
 * code. New mechanisms, among them DSA, finite-field DH, the TLS 1.2 and
 * IKE derivations, RIPEMD-160, BLAKE2b, Camellia, ARIA and RSA X9.31.
 *
 * 2.9.0, MINOR: security fixes (C_DeriveKey ignored CKA_ALLOWED_MECHANISMS
 * on the keys a parameter names; a protected key could be cut short by a
 * derivation and recovered a byte at a time; a copy lost its source's
 * nested templates; concurrent C_SetPIN calls) and
 * new capabilities: public session objects without a login, a private key
 * asked CKA_PRIVATE=FALSE made public, DSA and DH key import. A derivation
 * that shortens a protected key is refused, CKM_XOR_BASE_AND_DATA leaves the
 * approved set, and the IKE derivations want the prf's key type: callers
 * that relied on those meet new answers, hence the minor.
 *
 * 2.10.0, MINOR: a security fix (a copy lost its source's usage
 * attributes) and new capabilities: public token objects without a login,
 * CKA_CHECK_VALUE, C_VerifySignature, the message-based API, C_SignRecover
 * and C_VerifyRecover, domain parameter objects and DSA/DH parameter
 * generation. The first C_InitToken takes a 4-byte SO PIN and short data in
 * an *_ENCRYPT_DATA derivation is CKR_DATA_LEN_RANGE: new answers, hence
 * the minor.
 *
 * 2.11.0, MINOR: new capabilities, no advisory: the ANSI X9.63 KDFs in
 * CKM_ECDH1_DERIVE, the RFC 8032 EdDSA variants through CK_EDDSA_PARAMS, the
 * PIN retry flags in C_GetTokenInfo; fhsm-gui's expert mode; builds against
 * OpenSSL 4. A KDF, a context or phFlag that was
 * CKR_MECHANISM_PARAM_INVALID now runs: new answers, hence the minor.
 *
 * 2.12.0, MINOR: four security fixes (a damaged KWP blob and the token's
 * DEK, a search by a nested template, processes undoing each other's changes,
 * a store under 32 zero bytes) and CKM_HSS verification. Usages can be taken away, a NULL mechanism ends
 * an operation, invalid Edwards keys are refused: new answers, hence the
 * minor. */
#define FHSM_VERSION_MAJOR   2
#define FHSM_VERSION_MINOR   12
#define FHSM_VERSION_PATCH   0
/* No -FIPS suffix. It rode into LIB_VER (libfreehsm.so.2.0.0-FIPS), the
 * source tarball prefix and the build seed, asserting in three more places
 * a certification this project does not hold. The profile a
 * binary was built with is readable from CK_TOKEN_INFO and from
 * `fhsm-service --profile`; a version string is the wrong place for it,
 * and it was saying something worse than the profile anyway. */
#define FHSM_VERSION_STRING  "2.12.0"

/* SHA-256 of the entire signed binary --- declaration moved to
 * include/fhsm_integrity.h (the canonical location). Including
 * fhsm_integrity.h from any TU that needs the digest. */

/* ---------------------------------------------------------------------------
 * Return values --- all module functions return fhsm_rv_t (uint32_t). The
 * numeric values intentionally match PKCS#11 CKR_* so the façade layer
 * can pass them through to applications unchanged.
 *
 * Vendor-reserved codes (>= 0x80000000) are FreeHSM-specific extensions
 * per PKCS#11 §A.4. We use #define rather than an enum because C11
 * enumerator values are restricted to the int range.
 * ----------------------------------------------------------------------- */
typedef uint32_t fhsm_rv_t;

#define FHSM_RV_OK                          0x00000000u
#define FHSM_RV_CANCEL                      0x00000001u
#define FHSM_RV_HOST_MEMORY                 0x00000002u
#define FHSM_RV_DEVICE_MEMORY               0x00000031u  /* CKR_DEVICE_MEMORY : token storage full */
#define FHSM_RV_DEVICE_ERROR                0x00000030u  /* CKR_DEVICE_ERROR : token hardware fault (#109) */
/* CKR_PIN_LEN_RANGE. A PIN outside the advertised bounds is a value the user
 * can correct, not a caller bug; reporting it as CKR_ARGUMENTS_BAD told
 * applications the wrong thing and left operators with an error that named no
 * cause. PKCS#11 v3.2 has had this code all along. */
#define FHSM_RV_PIN_LEN_RANGE               0x000000A2u  /* CKR_PIN_LEN_RANGE : PIN outside FHSM_PIN_MIN/MAX_LEN */
#define FHSM_RV_BUFFER_TOO_SMALL            0x00000150u  /* CKR_BUFFER_TOO_SMALL : output buffer too small */
#define FHSM_RV_SLOT_ID_INVALID             0x00000003u
#define FHSM_RV_GENERAL_ERROR               0x00000005u
#define FHSM_RV_FUNCTION_FAILED             0x00000006u
#define FHSM_RV_ARGUMENTS_BAD               0x00000007u
#define FHSM_RV_ATTRIBUTE_VALUE_INVALID     0x00000013u
#define FHSM_RV_DATA_INVALID                0x00000020u
#define FHSM_RV_ENCRYPTED_DATA_INVALID      0x00000040u
#define FHSM_RV_ENCRYPTED_DATA_LEN_RANGE    0x00000041u
#define FHSM_RV_KEY_HANDLE_INVALID          0x00000060u
#define FHSM_RV_USER_ALREADY_LOGGED_IN     0x00000100u
#define FHSM_RV_USER_ANOTHER_ALREADY_LOGGED_IN 0x00000104u
#define FHSM_RV_RANDOM_SEED_NOT_SUPPORTED  0x00000120u
#define FHSM_RV_KEY_FUNCTION_NOT_PERMITTED  0x00000068u
#define FHSM_RV_OBJECT_HANDLE_INVALID       0x00000082u
#define FHSM_RV_KEY_SIZE_RANGE              0x00000062u
#define FHSM_RV_KEY_TYPE_INCONSISTENT       0x00000063u
#define FHSM_RV_MECHANISM_INVALID           0x00000070u
#define FHSM_RV_MECHANISM_PARAM_INVALID     0x00000071u
#define FHSM_RV_TEMPLATE_INCONSISTENT       0x000000D1u
#define FHSM_RV_DATA_LEN_RANGE          0x00000021UL
#define FHSM_RV_SESSION_PARALLEL_NOT_SUPPORTED 0x000000B4u
#define FHSM_RV_SESSION_READ_ONLY           0x000000B5u
#define FHSM_RV_SESSION_EXISTS              0x000000B6u
#define FHSM_RV_SESSION_READ_ONLY_EXISTS    0x000000B7u
#define FHSM_RV_SESSION_READ_WRITE_SO_EXISTS 0x000000B8u
#define FHSM_RV_OPERATION_ACTIVE            0x00000090u
#define FHSM_RV_OPERATION_NOT_INITIALIZED   0x00000091u
#define FHSM_RV_PIN_INCORRECT               0x000000A0u
#define FHSM_RV_PIN_LOCKED                  0x000000A4u
#define FHSM_RV_SESSION_CLOSED              0x000000B0u
#define FHSM_RV_SESSION_COUNT               0x000000B1u
#define FHSM_RV_SESSION_HANDLE_INVALID      0x000000B3u
#define FHSM_RV_SIGNATURE_INVALID           0x000000C0u
#define FHSM_RV_SIGNATURE_LEN_RANGE         0x000000C1u
#define FHSM_RV_TOKEN_NOT_PRESENT           0x000000E0u
#define FHSM_RV_USER_NOT_LOGGED_IN          0x00000101u
#define FHSM_RV_CRYPTOKI_NOT_INITIALIZED    0x00000190u
#define FHSM_RV_CRYPTOKI_ALREADY_INITIALIZED 0x00000191u

/* Vendor-reserved extensions (FreeHSM). */
#define FHSM_RV_KAT_FAILED                  0x80000001u
#define FHSM_RV_INTEGRITY_FAILED            0x80000002u
#define FHSM_RV_FIPS_NOT_APPROVED           0x80000003u
#define FHSM_RV_PIN_THROTTLED               0x80000004u
#define FHSM_RV_TPM_UNAVAILABLE             0x80000005u
#define FHSM_RV_KMS_QUORUM_FAILED           0x80000006u
#define FHSM_RV_SECURE_HEAP_EXHAUSTED       0x80000007u
#define FHSM_RV_RNG_FAILURE                 0x80000008u
/* An OpenSSL provider this build requires would not load -- distinct from
 * FIPS_NOT_APPROVED, which means "that mechanism is not approved in this
 * profile" and is answered per-call. A caller that special-cases the latter as
 * "try another mechanism" would misread an initialisation failure; there is no
 * other mechanism to try. Returned only from C_Initialize. */
#define FHSM_RV_PROVIDER_UNAVAILABLE        0x80000009u

/* ---------------------------------------------------------------------------
 * Operator roles (PKCS#11 CKU_*). Defined here in fhsm_common.h because
 * both fhsm_audit.h and fhsm_token.h reference it.
 * ----------------------------------------------------------------------- */
typedef enum fhsm_role_e {
    FHSM_ROLE_NONE = 0,
    FHSM_ROLE_SO   = 1,
    FHSM_ROLE_USER = 2
} fhsm_role_t;

/* ---------------------------------------------------------------------------
 * Cryptographic-module state machine (FIPS 140-3 §7.4.2)
 *
 *      ┌────────────────┐  POST OK         ┌──────────────────┐
 *      │ POWER-OFF      │ ───────────────► │ INITIALIZED      │
 *      └────────────────┘                  └──────────────────┘
 *              │  POST FAIL                          │
 *              ▼                                     │ login OK
 *      ┌────────────────┐                            ▼
 *      │ ERROR (latched)│                  ┌──────────────────┐
 *      └────────────────┘                  │ AUTHENTICATED    │
 *                                          └──────────────────┘
 *
 * The module ENTERS the ERROR state on any KAT failure, integrity check
 * failure, or critical RNG failure. The only exit from ERROR is a full
 * process restart (operator-attended re-initialization). This is required
 * by FIPS 140-3 §7.10.5 for ISO/IEC 19790:2012 conformance.
 * ----------------------------------------------------------------------- */
typedef enum fhsm_module_state_e {
    FHSM_STATE_POWER_OFF      = 0,
    FHSM_STATE_INITIALIZING   = 1,  /* POST in progress */
    FHSM_STATE_INITIALIZED    = 2,  /* POST passed, no user authenticated */
    FHSM_STATE_AUTHENTICATED  = 3,  /* CO or USER authenticated */
    FHSM_STATE_ERROR          = 4   /* latched, requires restart */
} fhsm_module_state_t;

/* Read-only query of current state. Thread-safe. */
fhsm_module_state_t fhsm_state_get(void);

/* Transition --- internal only, exposed for the test harness. */
fhsm_rv_t fhsm_state_set(fhsm_module_state_t s);

/* Latch ERROR state. Idempotent. Called by any service that detects an
 * integrity / KAT / RNG fault. All subsequent service calls return
 * FHSM_RV_FUNCTION_FAILED until the module is restarted. */
/* Forcibly return the module to POWER_OFF, bypassing the transition table.
 * The only caller is the post-fork reset in C_Initialize; see the definition
 * for why ERROR survives it. */
void fhsm_state_reset_after_fork(void);

void fhsm_state_latch_error(const char *reason);

/* ---------------------------------------------------------------------------
 * Secure heap allocator (FIPS 140-3 §7.9.5 zeroization)
 *
 *  Allocations go through OpenSSL's secure heap (OPENSSL_secure_malloc),
 *  which is a single mmap()-ed + mlock()-ed arena. CRYPTO_secure_clear_free
 *  zeroizes before return. This is the *only* allocator the cryptographic
 *  module is allowed to use for sensitive data. See docs/FIPS_140_3.md §5.
 *
 *  The arena size is configured at build time (default 8 MiB) and
 *  initialized in fhsm_secure_heap_init(). Subsequent allocations beyond
 *  the arena return NULL --- the caller MUST handle exhaustion gracefully.
 * ----------------------------------------------------------------------- */
#ifndef FHSM_SECURE_HEAP_BYTES
/* Secure-heap arena. Raised from 256 KiB for #127: sensitive object values now
 * live here, and FHSM_MAX_OBJECTS private keys of the largest kind the
 * module generates -- ML-DSA-87, 4 962 B measured -- need 4.85 MiB. 8 MiB is
 * the next power of two (OpenSSL's arena asserts on anything else) and leaves
 * headroom for the DEKs. This guarantees the worst case: a token filled
 * entirely with PQC private keys still fits. Operators with
 * larger tokens raise `secure_heap_kb` in freehsm.conf (#128); exhaustion is a
 * hard CKR_DEVICE_MEMORY, never a silent fallback to pageable memory.
 *
 * The arena is mlock'd, so it is charged against RLIMIT_MEMLOCK, unless the
 * process holds CAP_IPC_LOCK. Where mlock fails OpenSSL returns 2 from
 * CRYPTO_secure_malloc_init -- measured, not assumed -- and the `== 1` test in
 * fhsm_memory.c rejects the arena rather than accept one that is not
 * swap-excluded. */
#define FHSM_SECURE_HEAP_BYTES   (8 * 1024 * 1024)
#endif

/* The arena used when the default one cannot be locked and secure_heap_kb is
 * not set (#87). The default is also the usual RLIMIT_MEMLOCK, 8 MiB, so one
 * page locked by anything else in the process is enough to refuse it. OpenSSL
 * takes powers of two only: the next size down is half.
 *
 * It does not hold a full token of the largest keys. OpenSSL rounds each block
 * up to a power of two, so an ML-DSA-87 private key takes 8 KiB and 4 MiB hold
 * about 500 of them. Past that, CKR_DEVICE_MEMORY, as for any full arena. */
#define FHSM_SECURE_HEAP_FALLBACK_BYTES  (FHSM_SECURE_HEAP_BYTES / 2)

#ifndef FHSM_SECURE_HEAP_MINSIZE
#define FHSM_SECURE_HEAP_MINSIZE 32  /* must be a power of 2 */
#endif

fhsm_rv_t  fhsm_secure_heap_init(void);
void      *fhsm_secure_malloc(size_t n);
void      *fhsm_secure_zalloc(size_t n);   /* zero-initialized */
void       fhsm_secure_free(void *p);
size_t     fhsm_secure_heap_used(void);
size_t     fhsm_secure_heap_total(void);

/* Force-zeroize a buffer NOT allocated through fhsm_secure_malloc
 * (e.g. a transient stack buffer). Compiler-barrier-protected so the
 * memset() cannot be elided as dead-store. */
void fhsm_zeroize(void *p, size_t n);

/* Constant-time compare. Used everywhere a length-mismatch or content-
 * mismatch on sensitive material is checked (HMAC tags, PINs, KAT
 * expected outputs). */
int fhsm_ct_memcmp(const void *a, const void *b, size_t n);

/* ---------------------------------------------------------------------------
 * Sized-buffer convenience type (passed by value, immutable view).
 * ----------------------------------------------------------------------- */
typedef struct fhsm_slice_s {
    const uint8_t *data;
    size_t         len;
} fhsm_slice_t;

#define FHSM_SLICE(p, n)  ((fhsm_slice_t){ (const uint8_t *)(p), (size_t)(n) })

/* ---------------------------------------------------------------------------
 * Build-time switches --- guarded so the evaluator can audit them at a
 * single point of the source tree.
 * ----------------------------------------------------------------------- */

/* There was a FHSM_FIPS_ONLY here, said to restrict C_* to the approved
 * mechanisms, with fhsm_fips_mode() to read it. Nothing read either: what
 * restricts the mechanisms is the build profile (PROFILE=nist-approved-only,
 * fhsm_build_fips_strict in src/gen/fhsm_dispatch.c), and what tightens
 * their use is the runtime mode (fhsm_mode_is_fips). A switch an evaluator
 * is told to audit and that decides nothing is worse than none; removed in
 * 2.11.0. */

/* Whether the audit log may be switched off at all.
 *
 * This constant used to say "the audit log is mandatory", was referenced in
 * three comments, and was enforced nowhere -- docs/ROADMAP.md called it "a
 * constant a comment describes as aspirational". Meanwhile the log could be
 * switched off in the worst possible way, by pointing FHSM_AUDIT_LOG at
 * /dev/null: silently, undocumented, with the module still claiming a
 * guarantee it was no longer providing.
 *
 * It now has one narrow meaning, and only one:
 *
 *   1 -- FHSM_AUDIT=off is REFUSED. The module will not start without a log.
 *        This is the default, and the right setting for a build packaged for
 *        an administration: the distributor decides that nobody downstream can
 *        turn the record off.
 *   0 -- FHSM_AUDIT=off is honoured, loudly. The operator must ask for it by
 *        name; it is never the accidental result of a path.
 *
 * What it does NOT govern is what happens when a log that is switched ON
 * cannot be written. That is always fatal, whatever this is set to: if you
 * asked for a record, a record you cannot write stops the module. */
#ifndef FHSM_AUDIT_MANDATORY
#define FHSM_AUDIT_MANDATORY 1
#endif


/* When 1, PIN throttling is enabled (exponential backoff after each
 * failed login). The base delay is FHSM_PIN_THROTTLE_BASE_MS. */
#ifndef FHSM_PIN_THROTTLE_BASE_MS
#define FHSM_PIN_THROTTLE_BASE_MS 500
#endif
#ifndef FHSM_PIN_THROTTLE_MAX_MS
#define FHSM_PIN_THROTTLE_MAX_MS  60000
#endif
/* PIN length bounds, in one place.
 *
 * They used to be the literals 4 and 64, written five times: three
 * enforcement sites (C_InitToken, C_InitPIN, C_SetPIN) and the two fields
 * C_GetTokenInfo advertises. Nothing tied them together, so the module could
 * have ended up advertising bounds it did not enforce, or enforcing bounds it
 * did not advertise -- and an application that trusts ulMinPinLen would have
 * been the one to find out. */
#ifndef FHSM_PIN_MIN_LEN
#define FHSM_PIN_MIN_LEN          4
#endif
#ifndef FHSM_PIN_MAX_LEN
#define FHSM_PIN_MAX_LEN          64
#endif

#ifndef FHSM_PIN_MAX_FAILED
#define FHSM_PIN_MAX_FAILED       5
#endif

/* How many sessions one application may hold open at once, in one place.
 *
 * It used to be three places that had to agree and did not:
 *
 *   src/fhsm_session.c   #define FHSM_MAX_SESSIONS 128, local to that file
 *                        and therefore invisible to the rest of the module
 *   src/fhsm_pkcs11.c    five operation tables of [256], a bare literal 256
 *                        in op_slot(), another in C_CloseAllSessions, and a
 *                        comment asserting "FHSM_MAX_SESSIONS = 256"
 *   src/fhsm_pkcs11.c    g_finds[FHSM_MAX_SLOTS * 32], which equals 128 only
 *                        because there happen to be four slots
 *
 * 128 < 256 hid it: every handle the session table could issue landed inside
 * every other bound. Raise the cap -- the first thing a service (#111) would
 * do -- and it stopped hiding. Measured with -DFHSM_MAX_SESSIONS=512:
 * 511 sessions opened, 511 accepted C_Login, and 255 could perform an
 * operation. The rest answered CKR_SESSION_HANDLE_INVALID for handles the
 * module had issued itself moments earlier.
 *
 * The cost of this constant is not free and should be visible before anyone
 * raises it: the per-session operation state is five tables of ~4992 bytes,
 * so ~24 KiB of reserved .bss per session, ~30 KiB resident once a session is
 * opened (C_OpenSession zeroes its slots, faulting the pages in). At 128 that
 * is ~3 MiB reserved; at 512 it would be ~12.5 MiB, held whether the sessions
 * are working or idle. See docs/REST_API_DESIGN.md. */
#ifndef FHSM_MAX_SESSIONS
#define FHSM_MAX_SESSIONS         128
#endif

#ifdef __cplusplus
}
#endif

#endif /* FHSM_COMMON_H */
