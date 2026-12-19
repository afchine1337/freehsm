<!--
SPDX-FileCopyrightText: 2026 Afchine Madjlessi <afchine.mad@gmail.com>
SPDX-License-Identifier: Apache-2.0
-->

# FreeHSM v2.11.0

A minor release, with no security advisory. `fhsm-gui` gains an expert
mode, for whoever develops, integrates or validates a PKCS#11 module,
FreeHSM or another. The module closes the gaps that made pkcs11-provider's
CI run FreeHSM with features turned off: the ANSI X9.63 KDFs in ECDH
derivation, the EdDSA variants selected by `CK_EDDSA_PARAMS`, and the PIN
retry flags. It also stops leaving OpenSSL errors on the caller's error
queue, which made TLS fail through pkcs11-provider (#49).

A review of the audit log and the error state found results leaving the
module with no durable record: a call whose audit line could not be made
durable returned its result anyway, some calls wrote no line at all, and
53 entry points went on working after the module had entered its error
state. Each now fails instead. Strict mode now refuses, and leaves out of
the mechanism list, what the `nist-approved-only` build does.

**Upgrade.** Nothing to migrate: the token format is unchanged, and a
token written by 2.11.0 opens with 2.10.0. What changes is that some
requests refused until now are carried out, and that an `all-mechanisms`
build in strict mode refuses the mechanisms NIST has not approved (see
"Answers that change").

---

## fhsm-gui: expert mode

A third position of the mode selector, after Exploration and Operator, which
is unchanged. Expert mode makes the module's calls one at a time and shows
its answers as they are, refusals by their `CKR_*` name. It works with any
PKCS#11 module, not only FreeHSM. Documentation: `docs/FHSM_GUI.md`.

- **Module**: `C_GetInfo`, then `C_GetSlotInfo` and the whole of
  `C_GetTokenInfo` for every slot, every flag by name; every mechanism of a
  slot with its `C_GetMechanismInfo`.
- **Sessions**: several sessions at once, read-only or read-write, each
  with its `C_GetSessionInfo`; `C_Login` as any user type, `C_Logout`,
  `C_CloseSession`, `C_CloseAllSessions`, `C_SetPIN`, `C_InitPIN`.
- **Objects**: `C_FindObjects` with a template typed as text; every
  standard attribute of an object read on its own and shown decoded;
  `C_GetObjectSize`, `C_SetAttributeValue`, `C_CopyObject`,
  `C_CreateObject`, `C_DestroyObject`. A key's secret values are read only
  on request.
- **Operations**: digest, encrypt, decrypt, sign and verify, single-part or
  multi-part; sign and verify with recovery; wrap, unwrap and derive; key
  and key pair generation from templates; random bytes. A mechanism's
  parameter is typed one field per line and built in the standard's
  structure (GCM, CCM, CTR, ChaCha20-Poly1305, PSS, OAEP, ECDH1, EdDSA,
  additional context, HKDF), or given as raw bytes.
- **Import / export**: a PKCS#12 file, a certificate or a public key, DER
  or PEM, in; a certificate or a public key out.

It asks once before every call that changes the token, naming the call. The
call log names mechanisms and attribute types and gives byte counts; it never
shows a PIN, an attribute value or the data. A module that lacks one of the
calls expert mode adds still loads: each is optional to the tools' loader.

## ECDH with the X9.63 KDFs

`CKM_ECDH1_DERIVE` and `CKM_ECDH1_COFACTOR_DERIVE` take `CKD_SHA1_KDF`,
`CKD_SHA224_KDF` to `CKD_SHA512_KDF` and `CKD_SHA3_224_KDF` to
`CKD_SHA3_512_KDF` (PKCS#11 v3.2 §6.3.16), with or without shared data. The
derived key is the KDF output, as long as the template asks, up to 4,096
bytes. Only `CKD_NULL` was taken, so CMS with ECDH (RFC 5753) failed on the
token. `CKD_SHA1_KDF` is refused where NIST's rules apply, as OpenSSL's
FIPS provider refuses SHA-1 there. `CKM_ECDH_AES_KEY_WRAP` uses the same
code. The `CKD_*_KDF_SP800` family is still refused.

## The EdDSA variants

`CKM_EDDSA` takes `CK_EDDSA_PARAMS` (PKCS#11 v3.2 Table 73, RFC 8032): on
an Ed25519 key, Ed25519ctx, or Ed25519ph with `phFlag`; on an Ed448 key,
Ed448 with a context, or Ed448ph. With `phFlag` the data is the message,
and the module computes SHA-512 or SHAKE256 of it. A context is at most 255
bytes.

Ed25519ctx is refused:
- where NIST's rules apply (the `nist-approved-only` profile and
  `FHSM_MODE=strict`): FIPS 186-5 does not approve it;
- by a signed module, which loads only OpenSSL's FIPS provider, and that
  provider has no Ed25519ctx;
- over an empty context, as RFC 8032 §5.1 advises.

## The PIN retry flags

`C_GetTokenInfo` reports `CKF_USER_PIN_COUNT_LOW` after a wrong user PIN
and `CKF_USER_PIN_FINAL_TRY` when one more would lock it, and the same two
for the SO PIN. Only the `*_LOCKED` flags were reported, so an application
could not stop before locking the token. pkcs11-provider refuses to try a
PIN on the final try.

## Fixed

- **OpenSSL errors left on the caller's error queue (#49).** The module's
  OpenSSL calls share the calling thread's error queue, and a call that
  returned `CKR_OK` could leave entries there. libssl took one as its own
  and closed a TLS connection after an ECDH handshake on the token. Every
  outermost `C_` call now removes what it added, and keeps what the caller
  had already queued.
- **Builds with GCC 16**, which turned a counter that was set and never
  read into an error under `-Werror`, and two buffer sizes in the tools
  and a test, found and fixed by Sebastian Andrzej Siewior (#68).
- **Builds against OpenSSL 4**, which made `ASN1_STRING` opaque and returns
  several X.509 getters `const`. Both profiles pass against 4.1.1, and a CI
  job now builds and tests against it. A signed module also passes against
  4.1.1's own FIPS provider, in CI too. OpenSSL 3.5 stays the
  release target.
- **`CKR_DEVICE_MEMORY` was returned as `0x131` (#52).** PKCS#11 defines
  it as `0x31`; `0x131` is no PKCS#11 code. Since 1.5.0 a full object
  store or a full secure heap reached the application as an unknown error.
  Reported and fixed by Jakub Jelen.
- **A process using the module through pkcs11-provider crashed at exit
  with OpenSSL 4 (#55).** OpenSSL 4 cleans up in a library destructor,
  after the module's own, and pkcs11-provider's teardown then closed its
  sessions and called `C_Finalize`: two audit HMACs through an OpenSSL
  being torn down, and a SIGSEGV once the work was done. A process that
  exits without `C_Finalize` is now finalized by the module itself, from
  an exit handler that runs before OpenSSL's cleanup, and its audit log
  ends with `module_finalize`. A forked child that exits writes nothing to
  its parent's log.
- **The DRBG's Adaptive Proportion Test fired far later than SP 800-90B
  says (#56).** Its cutoff was 51, from no SP 800-90B table, with the alarm at
  the 52nd occurrence; SP 800-90B §4.4.2 gives 19 for a 512-byte window,
  H = 8 and α = 2^-40, and that is the cutoff now. A new test feeds the
  health tests biased streams and checks both sides of every cutoff.
  `docs/RNG.md` was rewritten from the code.
- **A failed random draw was used as if it had succeeded (#57).** After an RNG
  alarm, `C_InitToken` could write a token whose data-encryption key was all
  zeros, PIN changes and store writes went ahead with unfilled salts and
  nonces, and creating an object before a login could hang. Every draw is
  now checked; a failure ends the operation and leaves the token as it was.
- **Re-initialising a TPM-sealed token made it unusable (#58).** The TPM
  companion file kept the old data-encryption key, and every login after
  `C_InitToken` answered `CKR_DEVICE_ERROR`. The new key is now sealed in
  the same step as the token file is written.
- **An operation whose audit record could not be written still returned
  its result (#59).** After a failed audit write or `fdatasync`, the
  call that wrote the event, and every call after it, still returned its
  signature, plaintext or new key, with no durable record of it. That
  call now fails with `CKR_FUNCTION_FAILED`, its output wiped and any key
  it created destroyed.
- **A module in its error state went on signing, encrypting and decrypting
  (#60).** After an RNG alarm, a failed pairwise test or a failed audit
  write, 53 entry points, signing, encryption, decryption, verification and
  digests among them, did not check the error state. Every entry point now
  refuses in that state, except `C_Finalize` and the status queries.
- **An audit log on `/dev/null` or a FIFO stopped the module at start-up
  (#61).** The module took a barrier on a stream, `fdatasync` failed there,
  and the error state was latched at the first event. A stream now gets
  its lines and no barrier.
- **Some results left the module with no audit line at all (#62).**
  Encryption and decryption in several calls, MACs computed or verified,
  `C_SignRecover`, `C_VerifyRecover` and a key's value read in clear by
  `C_GetAttributeValue` wrote nothing to the log. Each now writes one line,
  refusals of a verification included, and hands nothing over if that line
  cannot be made durable.
- **The audit log never recorded the module entering its error state
  (#63).** The line saying why was chained with an HMAC the error state
  refused, so it was dropped, whatever the cause, and so was every event
  after it. It is now written, with its reason.
- **Strict mode ran mechanisms NIST has not approved (#64).** About twenty
  checks read the build profile alone, so an `all-mechanisms` build with
  `FHSM_MODE=strict` still ran SHA-1 and MD5 digests, 3DES, RSA PKCS #1
  v1.5 encryption and key transport, raw RSA, SHA-1 signatures, the
  composite signature and X25519/X448, and listed every non-approved
  mechanism. Strict mode now lists and refuses what the
  `nist-approved-only` build does.
- **Key generation and the digest of a key wrote no audit line of their
  own (#66).** A key made by `C_GenerateKey` or `C_GenerateKeyPair` left
  only the store's `object_create` line, the same as an imported key, and
  a digest that took a key (`C_DigestKey`) wrote none. They now write
  `generate_key`, `generate_keypair` and `digest`; a key whose line cannot
  be made durable is destroyed, and a digest is not handed over.

`FHSM_FIPS_ONLY` and `fhsm_fips_mode()` are removed: nothing read them.

## Answers that change

- `CKM_ECDH1_DERIVE` and `CKM_ECDH1_COFACTOR_DERIVE` with an X9.63 KDF:
  `CKR_OK`, where it was `CKR_MECHANISM_PARAM_INVALID`.
- `CKM_EDDSA` with a context or `phFlag`: `CKR_OK`, where it was
  `CKR_MECHANISM_PARAM_INVALID`, except in the cases above.
- `C_GetTokenInfo` after a wrong PIN: the `*_COUNT_LOW` and `*_FINAL_TRY`
  flags.
- A full object store or secure heap: `CKR_DEVICE_MEMORY` (`0x31`), where
  it was `0x131`.
- A process that exits without `C_Finalize`: a `module_finalize` line
  closes its audit log, and any PKCS#11 call made after that, from an
  exit handler or a library destructor, returns
  `CKR_CRYPTOKI_NOT_INITIALIZED`.
- Any call but `C_Finalize` and the status queries, once the module is in
  its error state: `CKR_FUNCTION_FAILED`, where 53 entry points went on
  working.
- An operation whose audit line cannot be made durable:
  `CKR_FUNCTION_FAILED` and no output, where it was `CKR_OK` and its
  result. This now includes multi-part encryption, decryption and MACs,
  MAC verification, `C_SignRecover`, `C_VerifyRecover`, a key value
  read in clear, key and key pair generation (no key is returned) and
  `C_DigestFinal` after `C_DigestKey`, which wrote no line before.
- An `all-mechanisms` build in strict mode: a mechanism NIST has not
  approved is no longer listed, and a call naming one answers
  `CKR_MECHANISM_INVALID`, as in the `nist-approved-only` build.
- `C_GetInfo` with the audit log off (`FHSM_AUDIT=off`, in a build that
  allows it) or on a stream (`/dev/null`, a FIFO): `libraryDescription`
  reads `FreeHSM C - AUDIT OFF`, or `FreeHSM C - TEST, AUDIT OFF` under
  the integrity bypass (#67). `fhsm-token info` prints it on a first
  `module` line.

## Measured

New: `tests/test_ecdh_x963.c`, `tests/test_eddsa_variants.c` (RFC 8032
§7.2 to §7.5), `tests/test_pin_flags.c`, `tests/test_err_queue.c`,
`tests/test_finalize_after_release.c`, `tests/test_drbg_health.c`,
`tests/test_rng_failure_paths.c`, `tests/test_audit_failure_op.c`, `tests/test_error_state.c`,
`tests/test_audit_coverage.c`, `tests/test_pairwise_error.c`,
`tests/test_strict_refuses.c`, `tests/test_unlisted_refused.c` (every
mechanism NIST has not approved answers `CKR_MECHANISM_INVALID` where it
is not listed). For
expert mode: `test_p11_names`, `test_p11_template`, `test_p11_mech`,
`test_p11_loader`, `test_pkiops_expert`, `test_pkiops_objects_x`,
`test_pkiops_ops_x` (SHA-256, SP 800-38A, the GCM specification's test
case 4, RFC 4231, RFC 3394) and `test_pkiops_io_x` (RSA, EC and Ed25519
keys made with OpenSSL, imported, used through the module, verified with
OpenSSL, exported byte for byte).

`make tests` in both profiles, green, against OpenSSL 3.5 and 4.1.1, and
`scripts/run_fips_tests.sh` on a signed all-mechanisms module. By hand on
2026-12-13, `scripts/run_fips_tests.sh` against OpenSSL 4.1.1's own FIPS
provider, signed module, both profiles: 160 of 160 tests with the provider
loaded, none falling back. That provider has no Ed25519ctx either, and the
module refuses it at `C_SignInit` as it does with 3.5.

pkcs11-provider's `freehsm` test suite (main at 0f7cd77), against
OpenSSL 4.1.1, all-mechanisms module: 40 passed, 0 failed, 2 skipped.
Without #55, `pem_encoder` and `uri` ended in SIGSEGV.

CI runs pkcs11-check 0.3.5, with no known failure listed, green on both
profiles. By hand, full corpus, unsigned module, OpenSSL 3.5.10, on
2026-12-13 (`main` at b9c07fad1):
- nist-approved-only: 63,315 passed, 0 failed, 0 crashed;
- all-mechanisms: 85,075 passed, 0 failed, 0 crashed.

Against the 2026-12-05 runs, the ten `test_eddsa.py` tests of contexts,
prehash and cross-verification now pass in all-mechanisms (three in
nist-approved-only, where Ed25519ctx stays refused). One other test moved
in all-mechanisms, from xfail to passed:
`test_unwrap_malformed_template[rsa-swap_asym_class_secret_type]`, whose
setup was refused with `CKR_KEY_SIZE_RANGE` on 12-05.

pkcs11-provider's test suite against the all-mechanisms build, with the
X9.63 KDFs, the EdDSA parameters and the `tls` test turned on: 41 passed,
1 skipped (`ecxc`). `tlsfuzzer` stays off: pkcs11-provider generates its
ephemeral TLS keys as token objects and never destroys them, more than a
token holds over a thousand handshakes
(openssl-projects/pkcs11-provider#850).

## Verifying this release

    scripts/release.sh 2.11.0
