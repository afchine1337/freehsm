<!--
SPDX-FileCopyrightText: 2026 Afchine Madjlessi <afchine.mad@gmail.com>
SPDX-License-Identifier: Apache-2.0
-->

# FreeHSM v2.12.0

A minor release with four security fixes. A damaged key blob given to
`C_UnwrapKey` could make every object of a token unreadable, found by Denis
Mingulov. A search by a nested template could write to a stale address.
Several processes on one token undid each other's changes, a new PIN and a
destroyed key included. A login accepted an object store that
anyone able to write the token file could have made. The module also
verifies HSS/LMS signatures, and fixes seven reports by Alexandre Laroche.

**Upgrade.** Three things to read first:

- **Stop every process that uses the token, then upgrade them all.** A change
  is now made under a lock, `<token file>.lock`. An earlier version takes no
  lock and still writes the token from its own memory. The token format is
  unchanged.
- **A token left unreadable by a damaged blob is recovered at its next
  login**, which says so on stderr and in the audit log. Copy the token file
  before that login, and check its keys after it (`docs/AGD_OPE.md` §4.5c).
- **A store damaged by a wrong PIN in 2.5.0 or earlier, and never opened
  since, is no longer recovered on its own.** Set
  `FHSM_RECOVER_ZERO_KEY_STORE` for one login (`docs/AGD_OPE.md` §4.5b).

**If you encrypt in parts with the input and the output in the same buffer**,
in AES-ECB, AES-CBC or 3DES and with parts that are not whole blocks, check
that the data decrypts: see "Wrong output in a shared buffer" below.

Four security advisories accompany this release; `SECURITY.md` has them.

---

## A damaged blob made a token unreadable

**GHSA-rwwp-x6x2-74rg.** When a `CKM_AES_KEY_WRAP_KWP` blob fails its check,
OpenSSL clears 8 bytes more than the plaintext. This is fixed in OpenSSL
3.5.10 and 4.1.0, and was not in 3.6.5. Since 2.6.1, `C_UnwrapKey` gave it a
buffer of exactly the plaintext, in the secure heap, and the 8 bytes fell in
the next allocation. Most often that was the token's data key: the next
change saved the store under the damaged key, and after the following login
no object could be used. It could also be the value of a key, which then
gave wrong results with `CKR_OK`. Whoever supplied the blob needed neither a
PIN nor the wrapping key. Affects v2.6.1 to v2.11.0.

The buffer now has the room OpenSSL's documentation asks for. A login that
finds a store saved under the damaged key recovers it, puts it back under
the right one and logs `store_dek_repaired`. A key whose own value was
damaged cannot be recovered: restore it from a backup.

Reported by Denis Mingulov, found with pkcs11-check.

## A search by a nested template

**GHSA-36hm-2ff8-352m.** `C_FindObjectsInit` with `CKA_WRAP_TEMPLATE`,
`CKA_UNWRAP_TEMPLATE` or `CKA_DERIVE_TEMPLATE` read the object's template into
memory it had not cleared, and could write the values inside, up to 48 bytes
each, to whatever address that memory held. Affects v2.7.0 to v2.11.0. The
templates are now compared in place, and such a search finds its object.

## Several processes on one token

**GHSA-4663-8x76-6q6f.** A process kept the token as it had read it, and its next
write put that back. A PIN changed elsewhere went back to the old one, a
destroyed key returned, keys made by another process were lost, and the
limit of five wrong PINs applied to each process on its own. Every call
answered `CKR_OK`. Affects v1.1.0 to v2.11.0.

A change, and a login, now take a lock and read the file again first. Wrong
PINs are counted together, whichever process they come from. A search finds
what other processes made, and handles do not change.
`C_SetAttributeValue` writes only the attributes it is given.

If you changed a PIN while other processes had the token open, check after
upgrading that the old one is refused.

## A store encrypted under 32 zero bytes

**GHSA-4vm9-q4j2-xqr8.** Since 2.5.1 a login accepted such a store, to give back
objects that a wrong PIN had damaged in 2.5.0 and earlier. Anyone can
encrypt under 32 zero bytes, so whoever could write the token file could
plant keys of their own, marked `CKA_TRUSTED` if they liked, without a PIN.
Affects v2.5.1 to v2.11.0.

A login now leaves such a store alone and logs `store_zero_key`. If someone
else could have written your token file, check that every key in it is yours.

## HSS/LMS signature verification

`CKM_HSS` verifies the hash-based signatures of RFC 8554 and SP 800-208.
The public key is imported with `C_CreateObject` as `CKK_HSS`. All twenty
LMS and sixteen LM-OTS parameter sets are taken: SHA-256, SHA-256/192,
SHAKE256 and SHAKE256/192. OpenSSL's LMS is used where its provider has it
(3.6 and later, built with `enable-lms`), the module's own verifier
elsewhere. Strict mode uses the provider's only, and does not offer the
mechanism without it. Signing is not implemented.

## Wrong output in a shared buffer

PKCS#11 lets `C_EncryptUpdate` and `C_DecryptUpdate` read and write the same
buffer. With the block modes (AES-ECB, AES-CBC, AES-CBC-PAD and the 3DES
ones), a part that followed an incomplete block, or any part but the first of
a padded decryption, was overwritten before it was read. The output was wrong
and the call answered `CKR_OK`. Data encrypted that way cannot be recovered.
Separate buffers, calls in one part, AES-CTR and AES-GCM were not affected.

## Fixed

- **`C_UnwrapKey` with `CKM_AES_KEY_WRAP` takes a zero-padded private key**,
  as PKCS#11 has it.
- **A search by a value above 8192 bytes** finds the object.
- **The module stays in memory after `dlclose`.** A thread that had used it
  crashed when it ended after the module was unloaded.

- **`C_CloseAllSessions` closes the sessions of the slot it is given (#72).**
  It refused every slot but 0, and on slot 0 closed the sessions of all four.
- **The session limit is the one advertised (#73)**, 127, and
  `C_GetTokenInfo` counts the sessions open on the slot.
- **A NULL mechanism ends the active operation (#75)** in `C_EncryptInit`,
  `C_DecryptInit`, `C_DigestInit`, `C_SignInit` and `C_VerifyInit`.
- **A secret key has a length its type allows (#71)**, however it was made: a
  16-byte `CKK_DES` key could be unwrapped.
- **The concatenations and `CKM_XOR_BASE_AND_DATA` read `CKA_VALUE_LEN`
  (#74)**, which they ignored.
- **An imported Ed25519 or Ed448 public key is checked (#76).** Strings that
  are no point of the curve, and points of small order, are refused: under
  some of those, a signature made without a private key verifies. Keys
  imported by an earlier version are not checked again.
- **`CKA_SEED` is checked against `CKA_VALUE` (#76)** when an ML-KEM or ML-DSA
  private key is imported.
- **`C_SetAttributeValue` takes a key's usages away (#82)**, `CKA_SIGN` or
  `CKA_ENCRYPT` for example, and does not give them back.

#71 to #76 and #82 were reported by Alexandre Laroche. `docs/AGD_OPE.md` now
says to end every thread that used the module before `C_Finalize` and
`dlclose` (#83, Denis Mingulov).

## Answers that change

- `C_OpenSession` past the limit: `CKR_SESSION_COUNT`, where it was
  `CKR_HOST_MEMORY`.
- `C_CloseAllSessions` on a slot other than 0: `CKR_OK`, where it was
  `CKR_SLOT_ID_INVALID`.
- The five `Init` functions above with a NULL mechanism: they end the
  operation, where they were `CKR_ARGUMENTS_BAD`.
- A concatenation or XOR asked a longer key than its result:
  `CKR_ATTRIBUTE_VALUE_INVALID`. One asked a shorter key than a protected
  base: `CKR_KEY_FUNCTION_NOT_PERMITTED`. Both were `CKR_OK`.
- An invalid Edwards public key, or a `CKA_SEED` of the wrong length:
  `CKR_ATTRIBUTE_VALUE_INVALID`. A seed that does not give the key:
  `CKR_TEMPLATE_INCONSISTENT`.
- `C_SetAttributeValue` of a usage to `CK_FALSE`: `CKR_OK`; back to
  `CK_TRUE`: `CKR_ATTRIBUTE_READ_ONLY`. Both were
  `CKR_ATTRIBUTE_TYPE_INVALID`.
- `C_GetAttributeValue` of a nested template with too small a buffer inside:
  `CKR_BUFFER_TOO_SMALL`, where it was `CKR_OK`.
- After another process re-initialises the token: `CKR_USER_NOT_LOGGED_IN`.

## Measured

New: `tests/test_unwrap_damaged.c`, `tests/test_cut_dek_store.c`,
`tests/test_multiproc_store.c`, `tests/test_zero_key_store.c`,
`tests/test_hss_kat.c`, `tests/test_hss_backends.c`,
`tests/test_session_slots.c`, `tests/test_init_null_cancel.c`,
`tests/test_secret_len.c`, `tests/test_import_checks.c`,
`tests/test_usage_oneway.c`, `tests/test_find_template.c`,
`tests/test_update_in_place.c`, `tests/test_kw_zero_pad.c`,
`tests/test_unload_thread.c`.

`make tests` in both profiles, green. `test_unwrap_damaged` was also run by
hand against OpenSSL 3.6.5, which clears the 8 extra bytes: it fails with the
earlier `C_UnwrapKey` and passes with this one.

CI runs pkcs11-check 0.3.5, green on both profiles. Version 0.5.0 was run by
hand on the code before the last fixes: it found the shared buffer, the zero
padding, the nested-template read, the long search and the unload.

## Verifying this release

    scripts/release.sh 2.12.0
