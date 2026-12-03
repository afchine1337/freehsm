<!--
SPDX-FileCopyrightText: 2026 Afchine Madjlessi <afchine.mad@gmail.com>
SPDX-License-Identifier: Apache-2.0
-->

# FreeHSM v2.10.0

A minor release with a security fix. Jakub Jelen found that a copy of a key
lost its usage attributes, so the copy could decrypt, sign, wrap, unwrap or
derive whatever its source was created to refuse; he sent the fix with his
report. Public token objects can now be made without a login, the second
part of #45. The release also fills the gaps left in PKCS#11 v3.2:
`CKA_CHECK_VALUE`, `C_VerifySignature`, the message-based functions,
`C_SignRecover` and `C_VerifyRecover`, and domain parameter objects with
DSA and DH parameter generation.

**Upgrade.** Three things to read before upgrading:

- **Going back to an older version loses pending objects.** A public token
  object made without a login is kept in the token file's public section
  until the next login takes it into the encrypted store. A version older
  than 2.10.0 shows it before a login and drops it at its next login. Log in
  once with 2.10.0 before going back.
- **The first `C_InitToken` of a slot takes a 4-byte SO PIN**, as
  `ulMinPinLen` says. It asked for 8. An SO PIN outside 4 to 64 bytes is
  `CKR_PIN_LEN_RANGE`, where it was `CKR_PIN_INCORRECT`.
- **A copy of a key keeps its source's usage.** An application that relied
  on a copy doing more than its source will see
  `CKR_KEY_FUNCTION_NOT_PERMITTED`.

One security advisory accompanies this release; `SECURITY.md` has it.

---

## Copies and their usage

**GHSA-6934-3j67-mvh3.** Since 1.5.0 the module stores a key's seven usage
attributes, `CKA_ENCRYPT` to `CKA_DERIVE`, in one byte, and refuses an
operation whose bit is clear. An object without that byte is taken as one
made before 1.5.0, with no restriction. `C_CopyObject` made the copy
without it, so the copy reported the class defaults and every operation its
class allows went through: a key created with `CKA_DECRYPT=FALSE`
decrypted, a key with `CKA_SIGN=FALSE` signed. pkcs11-provider copies the
keys it uses, and an RSA key it generated for encryption only signed.
Affects v1.5.0 to v2.9.0.

On v2.6.0 to v2.8.0 a copy also gave `CKA_DERIVE` to a key without it,
which the two derivation advisories of v2.9.0 required.

A copy now keeps the usage byte. If something other than your own
application could copy a key whose usage was restricted, treat the
restriction as not having held. `CKA_COPYABLE=FALSE`, which
`C_SetAttributeValue` can set and not unset, closes the path on an affected
version.

## Public token objects without a login (#45)

2.9.0 let a session that is not logged in make public session objects. A
read/write session now makes public token objects too, as PKCS#11 v3.2
§5.6 allows: public keys, certificates, domain parameters, and data objects
or secret keys asked `CKA_PRIVATE=FALSE` that are not sensitive. Without a
login there is no key to the encrypted store, so such an object is written
in clear in the token file's public section, marked pending, and the next
login takes it into the store, clearing `CKA_TRUSTED`. Until then it is
found, read, changed and destroyed like any public object. A process logged
in on the same token takes in what another process made, rather than
dropping it at its next write.

Two deviations from §5.6 remain, refused with `CKR_USER_NOT_LOGGED_IN`:

- a private key or a sensitive secret key as a token object, whose value
  would be on disk in clear; generated secret keys are sensitive unless the
  template asks `CKA_SENSITIVE=FALSE`;
- changing or destroying a token object already in the encrypted store,
  since the change could only be recorded in the unauthenticated section.

`docs/TOKEN_STORE_FORMAT.md` describes the format, under "Pending objects".

## New functions and objects

- **`CKA_CHECK_VALUE`** on secret keys and certificates, computed from the
  value on every read: the key's cipher over a zero block for AES, DES2,
  DES3, Camellia and ARIA, SHA-1 of the value otherwise. None on an AES-XTS
  key, nor on a key under 16 bytes on a SHA-1 rule.
- **`C_VerifySignatureInit` and its three companions** (v3.2), for every
  mechanism `C_VerifyInit` takes.
- **The message-based functions** (v3.0): encryption and decryption with
  `CKM_AES_GCM`, `CKM_AES_CCM` and `CKM_CHACHA20_POLY1305`, with the GCM and
  CCM IV generators; signing and verification with every mechanism
  `C_SignInit` takes but `CKM_AES_GMAC`, `CKM_HASH_ML_DSA`,
  `CKM_HASH_SLH_DSA` and the TLS MACs, whose parameter cannot serve many
  messages.
- **`C_SignRecover` and `C_VerifyRecover`** for `CKM_RSA_PKCS` and
  `CKM_RSA_X_509`, in the all-mechanisms build.
- **Domain parameter objects**, DSA, DH, X9.42 and EC; in the
  all-mechanisms build, DSA, PKCS #3 and X9.42 parameter generation at the
  sizes the key pair generators take.

## Fixed

- The first `C_InitToken` of a slot takes the SO PIN lengths
  `C_GetTokenInfo` advertises, found setting up python-pkcs11's test suite.
- The `*_ENCRYPT_DATA` derivations answer a key longer than the encrypted
  data with `CKR_DATA_LEN_RANGE`, as the mechanisms' description says.
- `CKM_DSA` takes a digest of 20, 28, 32, 48 or 64 bytes and refuses
  another.
- `C_Verify` and `C_VerifyFinal` refuse a signature length over 2^31 - 1.

## Answers that change

- A copy of a key with restricted usage: bound by it,
  `CKR_KEY_FUNCTION_NOT_PERMITTED` where it was `CKR_OK`.
- Public token objects before a login: `CKR_OK`, where it was
  `CKR_USER_NOT_LOGGED_IN`.
- A first `C_InitToken` with an SO PIN of 4 to 7 bytes: `CKR_OK`; outside 4
  to 64 bytes: `CKR_PIN_LEN_RANGE`, where it was `CKR_PIN_INCORRECT`.
- An `*_ENCRYPT_DATA` derivation asked a key longer than its data:
  `CKR_DATA_LEN_RANGE`, where it was `CKR_ATTRIBUTE_VALUE_INVALID` or
  `CKR_TEMPLATE_INCONSISTENT`.
- `CKM_DSA` with a digest of another length: `CKR_DATA_LEN_RANGE`.
- `C_VerifySignature*`: implemented, where they were
  `CKR_FUNCTION_NOT_SUPPORTED`.

## Measured

New: `tests/test_check_value.c`, `tests/test_verify_signature.c`,
`tests/test_message_crypt.c`, `tests/test_message_sign.c`,
`tests/test_sign_recover.c`, `tests/test_domain_params.c`,
`tests/test_public_token.c`. Extended: `tests/test_allowed_mechanisms.c`,
`tests/test_pin_length.c`, `tests/test_encrypt_data_derive.c`,
`tests/test_public_session.c`, `tests/test_public_objects.c`,
`tests/test_session_prelogin.c`.

`make tests` in both profiles, green.

CI runs pkcs11-check 0.3.2. By hand, full corpus, unsigned module, on
2026-12-03:
- nist-approved-only: 63,301 passed and 0 failed;
- all-mechanisms: 85,034 passed and 9 failed.

The nine failures are the harness's. Eight are the keyed BLAKE2b
mechanisms under `C_MessageSign`, now that they advertise message signing:
the known answer that test uses is not the one `test_blake2.py` checks the
same mechanisms against, which they pass (mingulov/pkcs11-check#120). The
ninth reads the value of a key that is sensitive by this token's default to
learn its length (mingulov/pkcs11-check#114). Two test files crash in both
profiles because the harness fills the buffer of a nested-template read with
a pattern, which the module takes as the pointers the caller gave
(mingulov/pkcs11-check#113).

python-pkcs11's test suite against the all-mechanisms build: 151 passed,
11 skipped (tests marked SoftHSM-only, and one that needs a second module),
3 failed that its maintainers are asked to mark or widen (pyauth/python-pkcs11#249).

## Verifying this release

    scripts/release.sh 2.10.0
