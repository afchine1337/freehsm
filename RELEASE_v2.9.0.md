<!--
SPDX-FileCopyrightText: 2026 Afchine Madjlessi <afchine.mad@gmail.com>
SPDX-License-Identifier: Apache-2.0
-->

# FreeHSM v2.9.0

A minor release with security fixes. Alexandre Laroche retested 2.8.0 and
found two ways to recover a secret key through `C_DeriveKey`: a key named
in a mechanism parameter was used whatever its `CKA_ALLOWED_MECHANISMS`
said, and a protected key could be cut short and then recovered a byte at
a time with an HMAC. Both are fixed, with an advisory each. So is a race in
`C_SetPIN`. Jakub Jelen found, and fixed, a third: a copy of a key lost the
nested templates that bound its source (#44). Public session objects can now be made without a login, which
pkcs11-provider needs (#45), and a private key asked `CKA_PRIVATE=FALSE` is
public outside strict mode. DSA and DH keys can be imported. The module's
OpenSSL calls run in a library context of their own, contributed by Jakub
Jelen (#40).

**Upgrade.** Four things to read before upgrading:

- **A derivation that makes a key shorter than a sensitive or unextractable
  base is refused** (`CKR_KEY_FUNCTION_NOT_PERMITTED`). That covers
  `CKM_XOR_BASE_AND_DATA` with short data, `CKM_EXTRACT_KEY_FROM_KEY`, and
  an IKEv1 application cutting a sensitive SKEYID_e to its cipher's length.
- **`CKM_XOR_BASE_AND_DATA` is no longer approved.** It is refused in strict
  mode and absent from the `nist-approved-only` build.
- **The IKE derivations want the prf's key type.** With `bDataAsKey` FALSE,
  and for the IKEv1 and IKEv2 prf+ derivations, a generic secret base key
  is now `CKR_KEY_TYPE_INCONSISTENT`: `CKK_SHA256_HMAC` for
  `CKM_SHA256_HMAC`, and so on.
- **A private key created with `CKA_PRIVATE=FALSE` is a public object**,
  outside strict mode. It was private whatever the template said.

Three security advisories accompany this release; `SECURITY.md` has them.

---

## Keys recovered through `C_DeriveKey`

### What was wrong

**GHSA-4prj-44j8-656c (#47).** PKCS#11 v3.2 §4.9 limits the mechanisms a
key is used with. `C_DeriveKey` read the list on the base key only. The
second key of `CKM_CONCATENATE_BASE_AND_KEY`, the `hSaltKey` of HKDF and
the keys of the four IKE derivations were taken whatever their list said.
A secret key restricted to `CKM_AES_GCM`, refused as a base key, was
appended to a known base as the second key. Affects v2.2.0 to v2.8.0.

**GHSA-376j-37f4-x496 (#48).** `CKM_XOR_BASE_AND_DATA`,
`CKM_EXTRACT_KEY_FROM_KEY` and `CKM_IKE1_EXTENDED_DERIVE` without g^xy copy
a base key's bytes into a key of the length the caller chooses. From a
protected base, the derived key kept the protection, so its value did not
read, but it could sign: an HMAC under a key whose bytes are all known but
the last leaves 256 guesses for it. A logged-in user recovered a 32-byte
generic secret in 32 derivations, and an AES-256 key in 33, by appending it
to a known base first. This is the attack Clulow described in 2003. Affects
v2.6.0 to v2.8.0; up to v2.5.1 the derived key read directly
(GHSA-4x45-2v79-28cj).

Both need a session logged in as the user and a secret key with
`CKA_DERIVE=TRUE`, which is FALSE by default for keys the module generates
or imports.

### What changed

- Each key a parameter names is checked against the mechanism where it is
  read, and refused `CKR_MECHANISM_INVALID` when its list leaves the
  mechanism out, as the base key is.
- A derivation that copies a protected key's bytes into a shorter key is
  refused `CKR_KEY_FUNCTION_NOT_PERMITTED`. The output is compared with the
  base's own length, since a floor would be reached with the known bytes a
  concatenation puts in front. As long or longer is taken, and a key in the
  clear is cut as before.
- `CKM_XOR_BASE_AND_DATA` is no longer approved: it is no key derivation
  that SP 800-56C, SP 800-108 or SP 800-135 describes.

### If you ran an affected version

If something other than your own application could log in to the token and
the token holds secret keys with `CKA_DERIVE=TRUE`, treat them as exposed
and replace them. The module does not change `CKA_DERIVE` on an existing
key, so such a key is protected only by upgrading.

## Copies and their policy (#44)

**GHSA-7f5w-rrv2-g6gr.** `C_CopyObject` copied the flags saying a key carried
`CKA_WRAP_TEMPLATE`, `CKA_UNWRAP_TEMPLATE` or `CKA_DERIVE_TEMPLATE`, but
not the templates. A key whose template read back empty was taken as
unrestricted, so the copy wrapped, unwrapped and derived whatever the
source's templates said. An unwrapping key whose template demanded
`CKA_EXTRACTABLE=FALSE` was copied, and the copy unwrapped the same blob as
an extractable key. Affects v2.2.0 to v2.8.0. `CKA_ALLOWED_MECHANISMS` was
lost the same way, and there the copy refused every mechanism.

A copy now keeps all four, and a key whose template cannot be read is
refused rather than taken as unrestricted. Found and fixed by Jakub Jelen,
from adding FreeHSM to pkcs11-provider's test suite. If something other
than your own application could copy such a key, treat what its template
protected as exposed. `CKA_COPYABLE=FALSE`, which `C_SetAttributeValue` can
set and not unset, closes the path on an affected version.

## `C_SetPIN` from the same old PIN (#46)

The old PIN was checked under one hold of the token mutex and the new one
installed under another. Several threads of one process holding the current
PIN could all succeed; the last PIN stored won, and every caller was told
`CKR_OK`. A PIN rotation meant to revoke a leaked PIN could be undone by
whoever held it, calling at the same moment. The new PIN is now installed
only over the wrap the old PIN opened: a call that finds another PIN in
place is `CKR_PIN_INCORRECT`, as in any serial order. Since v2.8.0 (#36).
No advisory: the caller already holds the PIN.

## Public session objects without a login (#45)

PKCS#11 v3.2 §5.6 gives a read/write public session access to public
objects. The module refused every object before a login, so
pkcs11-provider, which imports the keys an application hands it as session
objects, failed where SoftHSM, softokn and Kryoptic accept them. A session
that is not logged in now makes, uses, changes, copies and destroys public
session objects. A private object still needs the user, and a token object
still needs a login, since it is written to the encrypted store. The
objects keep their handles when the user logs in. A session object is now
never written to the token file.

## Private keys and `CKA_PRIVATE`

A private key created with `CKA_PRIVATE=FALSE` is now public, outside
strict mode, as a secret key has been since 2.8.0. It is never written to
the token file's public section: a token one is seen after a login, a
session one at once. A copy may make it private, not the reverse.

## DSA and DH key import

2.8.0 generated DSA and DH key pairs but could not import them. Now
`C_CreateObject` takes:

- `CKK_DSA` keys from `CKA_PRIME`, `CKA_SUBPRIME`, `CKA_BASE` and y or x
  (#42);
- `CKK_DH` keys from `CKA_PRIME`, `CKA_BASE` and y or x;
- `CKK_X9_42_DH` keys, with `CKA_SUBPRIME` as well.

The parameters are checked as key pair generation checks them, y must be a
valid public value and x lie in range. A DH private key was stored as its
raw x before, with `CKR_OK`, and could not be used.

## Fixed

- `CKM_CHACHA20` with a 64-bit counter takes its last block (#41): the
  room was one block short.
- The IKE derivations follow PKCS#11 v3.2 6.64 (#43): the base key's type
  as above, and the keys a parameter names no longer need `CKA_DERIVE`.
- X9.42 DH keys work in a signed module: the FIPS and base providers have
  no decoder for them, and every X9.42 key read back unusable.
- The module's OpenSSL calls run in a private library context (#40). They
  used the application's, where pkcs11-provider configured for this module
  sent a stored key back into the token and nested until
  `CKR_HOST_MEMORY`.

## Answers that change

- A key named in a derivation parameter whose `CKA_ALLOWED_MECHANISMS`
  leaves the mechanism out: `CKR_MECHANISM_INVALID`.
- A derivation that shortens a sensitive or unextractable base:
  `CKR_KEY_FUNCTION_NOT_PERMITTED`.
- `CKM_XOR_BASE_AND_DATA` in strict mode: `CKR_MECHANISM_INVALID`.
- An IKE base key of the wrong type: `CKR_KEY_TYPE_INCONSISTENT`. An IKE
  parameter key without `CKA_DERIVE`: `CKR_OK`, where it was
  `CKR_KEY_FUNCTION_NOT_PERMITTED`.
- The losing `C_SetPIN` of concurrent calls: `CKR_PIN_INCORRECT`.
- A copy of a key with a nested template: bound by it. A copy of a key
  with `CKA_ALLOWED_MECHANISMS`: limited to the list, where it refused
  every mechanism.
- Public session objects before a login: `CKR_OK`.
- DSA and DH key import: `CKR_OK`, where it was
  `CKR_TEMPLATE_INCONSISTENT`; a DH private key with x out of range:
  `CKR_ATTRIBUTE_VALUE_INVALID`.
- `CKM_CHACHA20` up to the counter's last block: `CKR_OK`, where it was
  `CKR_DATA_LEN_RANGE`.

## Measured

New: `tests/test_derive_aux_allowed.c`, `tests/test_derive_cut.c`,
`tests/test_set_pin_race.c`, `tests/test_session_prelogin.c`,
`tests/test_public_session.c`, `tests/test_app_context.c`. Extended:
`tests/test_dsa.c`, `tests/test_dh_pkcs.c`, `tests/test_dh_x942.c`,
`tests/test_chacha20_poly1305.c`, `tests/test_ike_prf.c`,
`tests/test_extract_pub_from_priv.c`, `tests/test_key_history.c`,
`tests/test_allowed_mechanisms.c`, `tests/test_nested_templates.c`.

`make tests` in both profiles, green.

CI now runs pkcs11-check 0.3.2. By hand, full corpus, unsigned module, on
2026-11-30:
- nist-approved-only: 62,988 passed and 0 failed;
- all-mechanisms: 84,465 passed and 1 failed.

The one failure is the harness's: a test reads the value of a key that is
sensitive by this token's default to learn its length
(mingulov/pkcs11-check#114). Two test files crash in both profiles because
the harness fills the buffer of a nested-template read with a pattern,
which the module takes as the pointers the caller gave
(mingulov/pkcs11-check#113). The five harness defects listed under 0.3.0
are fixed upstream.

## Verifying this release

    scripts/release.sh 2.9.0
