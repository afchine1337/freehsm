# FreeHSM C --- Architecture & module decomposition

## 1. Goals

This document describes the internal architecture of the C reimplementation of FreeHSM. The primary goal is to make the cryptographic boundary auditable in isolation, which is required by both FIPS 140-3 (single boundary, well-defined interfaces) and CC EAL4+ (ADV_TDS.3 basic modular design, ADV_FSP.4 complete functional specification).

It was reviewed against the code on 2026-12-17. Where the code and an earlier version of this text disagreed, the code was taken as the reference, and the sections below say what changed.

The Python POC remains the *reference implementation* for behavioural conformance at the **API** level: the C suite re-runs the same PKCS#11 traces. It is **not** an on-disk format reference — the POC used JSON, this module uses a fixed-layout binary store, and a POC `.tok` file does not open here. `docs/TOKEN_STORE_FORMAT.md` is authoritative on that, and said so while this line claimed byte-for-byte interop enforced by a `tests/test_token_interop.c` that has never existed.

## 2. Layer cake

```
                          ┌──────────────────────────┐
   ABI / TSFI ───────────►│  PKCS#11 C_* ABI         │
                          │  fhsm_pkcs11.c           │
                          │  (entry lock: apilock)   │
                          └────────────┬─────────────┘
                                       │ per-mechanism code
        ┌──────────────────────────────┼──────────────────────────────┐
        ▼                              ▼                              ▼
   ┌──────────┐                 ┌────────────┐                 ┌───────────┐
   │ Sessions │                 │   Tokens   │                 │  Crypto   │
   │ fhsm_    │                 │  fhsm_     │                 │  fhsm_    │
   │ session  │                 │  token     │                 │  crypto,  │
   └────┬─────┘                 └─────┬──────┘                 │  drbg     │
        │                             │                        └─────┬─────┘
        ▼                             ▼                              ▼
        ┌─────────────────────────────────────────────────────────────┐
        │  Cross-cut : state machine, secure memory, audit log        │
        │   fhsm_state, fhsm_memory, fhsm_audit                       │
        └─────────────────────────────────────────────────────────────┘
                                       │
                                       ▼
                     ┌───────────────────────────────────────┐
                     │ OpenSSL 3.5 or later (4.x included),  │
                     │ in the module's own library context:  │
                     │ the FIPS provider in a signed build,  │
                     │ the default provider otherwise        │
                     └───────────────────────────────────────┘
```

The arrows are one-way : the higher layers depend on the lower, never the reverse. Cross-cuts (state, memory, audit) are linked into every translation unit and have no caller-specific state.

Every OpenSSL call the module makes with a NULL library context goes to a private `OSSL_LIB_CTX`, which the entry lock makes the calling thread's default for the duration of each `C_*` call (`include/fhsm_apilock.h`). The application's own OpenSSL configuration — its providers, including pkcs11-provider pointed at this module — therefore never serves the module's operations.

## 3. Module responsibilities

| Module | Responsibility | TSFI |
|---|---|---|
| `fhsm_pkcs11.c` | `C_*` entry points: validate arguments, check the mechanism, run the operation, emit the audit event | **TSFI** |
| `fhsm_apilock.c` | The module-wide entry lock, the private OpenSSL library context, deferred release of values a running call may still read | internal |
| `fhsm_state.c` | Module state machine (FIPS 140-3 §7.4.2). Pthread-locked | internal |
| `fhsm_memory.c` | Secure heap wrappers, `fhsm_zeroize`, `fhsm_ct_memcmp` | internal |
| `fhsm_crypto.c` | EVP wrappers, KAT runner, provider load/unload | internal |
| `fhsm_drbg.c` | Health-tested front-end to OpenSSL's DRBG (`docs/RNG.md`) | internal |
| `fhsm_audit.c` | Append-only log, chained by HMAC | internal |
| `fhsm_token.c` | Fixed-layout binary token file (`docs/TOKEN_STORE_FORMAT.md`), PIN derivation, DEK wrap/unwrap, object store, throttle, lockout | internal |
| `fhsm_token_tpm.c`, `fhsm_tpm.c` | Optional TPM 2.0 sealing of the DEK (§11.3) | internal |
| `fhsm_session.c` | Bounded session table (128), slot↔token attach, role tracking | internal |
| `fhsm_integrity.c` | Boot integrity self-test (FIPS 140-3 §7.10.2) | internal |
| `fhsm_pairwise.c` | Pair-wise consistency test after key-pair generation (§11.2) | internal |
| `fhsm_mode.c`, `fhsm_conf.c` | Runtime mode, strict or permissive (§11.4), and the configuration file it reads | internal |
| `fhsm_composite.c` | Composite ML-DSA signatures | internal |
| `fhsm_create_attrs.c`, `fhsm_pq_params.c`, `fhsm_ecdsa_raw.c` | Parsers for `C_CreateObject` templates and ML-DSA/SLH-DSA parameters; ECDSA signature format conversion | internal |
| `src/gen/fhsm_dispatch.c`, `src/dispatch/*.c` | The generated mechanism table and the reference handlers it points at (§4) | internal |
| `kat/fhsm_kat_vectors.c`, `kat/cavp_extended.c` | Known-answer test vectors and runner | internal |

`src/fhsm_revocation.c` (the revocation database and OCSP responder body) belongs to the `fhsm-ca` tool, not to the library.

The library is compiled with `-fvisibility=hidden`. What it exports is the PKCS#11 API in `fhsm_pkcs11.c`, plus `fhsm_kat_results()` in `fhsm_crypto.c`, which the test harness reads; everything else is hidden.

## 4. Mechanism table

`scripts/gen_p11_thunks.py` is the single list of the mechanisms the module knows, each with its FIPS status, family, operation and handler. `make generate` writes three files from it, for the build profile given:

- `include/fhsm_pkcs11_mechanisms.h` — `CKM_*` constants and declarations;
- `src/gen/fhsm_dispatch.c` — `fhsm_mechanism_table[]`, sorted, with `fhsm_mechanism_lookup()`;
- `docs/MECHANISMS.md` — the reference.

In the `nist-approved-only` profile every non-approved mechanism's handler is `dispatch_reject_fips`.

**What the table is used for.** `C_GetMechanismList` and `C_GetMechanismInfo` are derived from it: a mechanism is advertised when its handler is a real one in the active profile and the loaded provider can perform it. Some entry points also refuse a mechanism the table does not advertise.

**What it is not.** It is not how operations are dispatched. Nothing in the module calls `fhsm_mechanism_table[].handler`: `C_EncryptInit`, `C_SignInit`, `C_DeriveKey` and their siblings switch on the mechanism by hand, and the `dispatch_*` functions in `src/dispatch/` are reference implementations. An earlier version of this section showed a table of `{ CKM_..., FHSM_FIPS_APPROVED, &dispatch_... }` entries consulted by a dispatcher before each call; that dispatcher does not exist. A mechanism can therefore be advertised and still be refused by every entry point; `tests/test_advertised_operational` lists those that are, and fails on any other.

## 5. Data flow for a typical operation (`C_Encrypt`, AES-GCM)

```
C_Encrypt(hSession, pData, ulDataLen, pEnc, pulEncLen)
       │
       │  1. Entry lock taken SHARED; the module's library context made the
       │     thread's default
       │  2. Module initialised and not in the error state ? else refused
       │  3. Session valid, an encryption operation active on it ? else refused
       │  4. Size query (pEnc == NULL) or buffer too small: answer the size
       ▼
per-mechanism code in fhsm_pkcs11.c
       │
       │  5. Key value from the object store (token or session object); a
       │     sensitive value lives in the secure heap
       │  6. IV: the caller's, or 12 bytes from fhsm_rng_bytes (a failed draw
       │     ends the call)
       │  7. EVP_CIPHER_CTX: EncryptInit / Update / Final / GET_TAG, freed
       ▼
operation ended; one audit event "encrypt" (session, role, return value)
       │
       ▼
lock released, caller's library context restored; return
```

One audit event per call, written once the result is known. It carries no data, no key and no lengths. (An earlier version of this section described four events per call, at entry, dispatch, primitive return and exit; the module never wrote them.)

## 6. Build & reproducibility

`scripts/build_reproducible.sh` builds the library twice in `Dockerfile.build` — Debian 13 (trixie), pinned by image digest, with Debian's OpenSSL — and compares the two digests. `docs/REPRODUCIBLE_BUILD.md` describes the procedure and what is pinned. `make dist` produces the source tarball, with fixed mtimes and ownership.

An earlier version of this section named Debian 12, OpenSSL 3.2 and a CMVP certificate number; none of them was in use.

## 7. Threading

| Lock | Scope | Held |
|---|---|---|
| `g_api_rw` (apilock.c) | Every `C_*` call. SHARED for most; EXCLUSIVE for `C_Initialize`, `C_Finalize`, `C_InitToken`, `C_DestroyObject`, `C_CloseSession`, `C_CloseAllSessions` | The whole call |
| `g_state_mu` (state.c) | Module state | Microseconds |
| `g_sess_mu` (session.c) | Session table | Table walk |
| `g_slots_mu` (pkcs11.c) | Slot table | Slot lookup |
| `t->mu` (per token) | One token | Login, PIN change, object store change, file write — including the PBKDF2 and AES-GCM they need |
| `g_audit_mu` (audit.c) | Audit log | One write + fsync |
| `g_mtx` (drbg.c) | Health-test state | One draw |
| `g_mtx` (mode.c) | Mode lookup | Once, then cached |

OpenSSL is called with locks held: the entry lock throughout every call, and a token's lock around the key derivation and encryption that protect its DEK. The writer-preferring entry lock is what keeps a destroy from freeing a value another session is reading (`include/fhsm_apilock.h`). An earlier version of this section said no lock was held across the OpenSSL boundary; that was not so.

## 8. Code-generation pipeline

```
scripts/gen_p11_thunks.py --profile=... (the mechanism list)
        │
        ├──►  include/fhsm_pkcs11_mechanisms.h
        ├──►  src/gen/fhsm_dispatch.c
        └──►  docs/MECHANISMS.md
```

`make generate PROFILE=nist-approved-only` or `PROFILE=all-mechanisms` (the default is `nist-approved-only`). The profile is fixed at build time and recorded in the library as `fhsm_build_fips_strict`. In the `nist-approved-only` build a non-approved mechanism is not advertised, and the entry points that consult the table refuse it. The runtime mode (§11.4) can make an `all-mechanisms` build strict; it cannot make a `nist-approved-only` build permissive.

There is no `include/fhsm_pkcs11.in.h` template and no generated public header: `fhsm_pkcs11.c` declares its own ABI.

## 9. Testing & coverage

| Suite | Driver | Scope |
|---|---|---|
| KAT | `kat/fhsm_kat_vectors.c` | Every approved primitive at `C_Initialize` |
| Unit and API | `make PROFILE=... tests` | The `tests/test_*.c` programs, both profiles in CI |
| Smoke | `tests/test_smoke.c` | End-to-end encrypt/decrypt + tamper |
| Dispatch | `tests/test_dispatch.c` | The generated table: ordering, weak/strong handlers |
| Advertised = operational | `tests/test_advertised_operational` | Every advertised mechanism is accepted by the operation it claims, apart from a listed few |
| Audit | `tests/test_audit_verify.c` and siblings | Chain verification, line injection rejection, back-pressure, group commit, multi-process |
| Fuzzing | `fuzz/` (`make -f fuzz/Makefile.fuzz`) | `C_CreateObject` templates, ML-DSA/SLH-DSA parameters, ECDSA signature conversion |
| ASan | `make asan` | Address sanitizer build of the suite |
| External | pkcs11-check, Wycheproof, OpenSC `pkcs11-tool`, pkcs11-provider's test suite | Run in CI or by hand; see `docs/PKCS11_CHECK_CAMPAIGN.md` |
| Token interop | *(none)* | **Not built.** See `docs/ATE_FUN.md` §Known gaps — and note that byte-level interop with the POC is not a goal: the store formats differ by design |

An earlier version of this table listed a token-parser fuzzer, a `make coverage` target with line and branch thresholds, and a `make memcheck` target. None of them exists.

## 10. Migration from the Python POC

There is no migration path for stored data. The POC stored tokens as JSON; this module stores a fixed-layout binary file, and neither reads the other's. What carries over is the PKCS#11 API and the behaviour behind it: an application written against the POC works against this module, on tokens provisioned here.

An earlier version of this section described replacing the library in place, with every slot, key, PIN counter and audit chain carrying over. That was never true of the on-disk format, and nothing tested it.

## 11. Additions since v1.1.0

### 11.1 Health-tested DRBG (`src/fhsm_drbg.c`)

See `docs/RNG.md`, which is the reference. In short: `fhsm_rng_bytes` draws from OpenSSL's DRBG through `fhsm_drbg_bytes`, which runs the SP 800-90B RCT (cutoff 6) and APT (W = 512, cutoff 19) and a 16-byte continuous test on its output, and adds input from four sources (SHA-384, `RAND_add`, entropy estimate 0) every 1 MiB or hour. An alarm latches the error state, and a failed draw ends the operation that asked for it. Key pairs are generated by OpenSSL and do not pass through it.

Lifecycle: `fhsm_drbg_init` is called by `fhsm_crypto_init` after the providers are loaded and before the KATs run.

### 11.2 Pair-wise consistency test (`src/fhsm_pairwise.c`)

Called by `C_GenerateKeyPair` after the key pair is generated and before anything is stored: RSA encrypt-decrypt round-trip, EC sign-verify, ML-KEM encapsulate-decapsulate, ML-DSA/SLH-DSA sign-verify. Its result is audited; a failure sets the error state and the key is not stored.

### 11.3 TPM 2.0 sealing (`src/fhsm_token_tpm.c` + `src/fhsm_tpm.c`)

Opt-in with `FHSM_TPM_SEALING=1`. A companion file `{path}.tpm` sits next to the token file; the `.tok` format does not change.

```
       fhsm_token_init                       fhsm_token_login (PIN correct)
              │                                       │
              ▼                                       ▼
     FHSM_TPM_SEALING=1 ?                     {path}.tpm exists ?
              │ yes                          yes │            │ no
              ▼                                  ▼            ▼
      fhsm_tpm_seal(DEK)            unseal, compare DEKs   sealing required ?
              │                     fails / differs │            │ yes
              ▼                                     ▼            ▼
      write {path}.tpm                  CKR_DEVICE_ERROR   login refused
```

`C_InitToken` on a sealed token (`fhsm_token_reinit`) seals the new DEK too: to `{path}.tpm.new` before the token is changed, renamed into place once the token file is written, dropped otherwise; a TPM that cannot seal refuses the re-initialisation. A token whose companion exists stays sealed even when `FHSM_TPM_SEALING` is no longer set. (Up to 2.10.0 the companion kept the old DEK, and every login after a re-initialisation was `CKR_DEVICE_ERROR`.)

A TPM that cannot unseal, or a sealed DEK that differs from the token's, is a device error, not a wrong PIN: it does not count against the PIN. `src/fhsm_tpm.c` runs the `tpm2` command-line tools by fork and exec, rather than linking libtss2, to stay clear of TSS API changes.

### 11.4 Runtime mode (`src/fhsm_mode.c`)

`FHSM_MODE` in the environment, else `mode =` in `/etc/freehsm/freehsm.conf`: `strict` or `permissive` (the older spellings `fips`, `legacy`, `default` are accepted with a warning). The answer is cached after the first lookup. Strict mode tightens what an `all-mechanisms` build accepts — minimum key sizes, private keys always private and sensitive, a private key's value never read in clear. Strict mode also refuses most non-approved mechanisms of an `all-mechanisms` build when they are called (`CKR_MECHANISM_INVALID`), though `C_GetMechanismList` still lists them, and not all of them yet: the MD5, SHA-1, RIPEMD-160 and BLAKE2b digests still run. Only the `nist-approved-only` profile removes them all. The key-size rules are written `fhsm_build_fips_strict || fhsm_mode_is_fips()`, so a `nist-approved-only` build applies them in either mode; the private-key rules test `fhsm_mode_is_fips()` alone, so they follow the mode in every build.

### 11.5 Updated layer cake

```
┌────────────────────────────────────────────────┐
│ PKCS#11 v3.2 façade (fhsm_pkcs11.c)            │
│ Entry lock + library context (fhsm_apilock.c)  │
├────────────────────────────────────────────────┤
│ Pair-wise test (fhsm_pairwise.c)               │
│ Mode (fhsm_mode.c, fhsm_conf.c)                │
│ Mechanism table (gen) + per-mechanism code     │
├────────────────────────────────────────────────┤
│ Token store (fhsm_token.c)                     │
│ TPM sealing (fhsm_token_tpm.c)                 │
├────────────────────────────────────────────────┤
│ Crypto primitives (fhsm_crypto.c)              │
│ Health-tested DRBG (fhsm_drbg.c)               │
│ TPM CLI wrapper (fhsm_tpm.c)                   │
├────────────────────────────────────────────────┤
│ Audit log + integrity + state machine          │
├────────────────────────────────────────────────┤
│ OpenSSL 3.5+ / 4.x: FIPS or default provider   │
└────────────────────────────────────────────────┘
```
