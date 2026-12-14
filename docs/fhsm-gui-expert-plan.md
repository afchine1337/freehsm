<!--
Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
SPDX-License-Identifier: Apache-2.0
-->

# `fhsm-gui`, expert mode — plan

Status: stages 1 to 4 built, 2026-12-14, on `gui-expert-mode`.

## What is being asked

The equivalent, inside `fhsm-gui`, of a generic PKCS#11 manager such as
IDRIX's Cryptoki Manager: load any module, and drive its `C_*` functions
directly, without writing code. Exploration mode teaches the PKI built on the
module; expert mode is for whoever develops, integrates or validates a module
— FreeHSM or another — and wants to see what each call answers.

## Decisions taken

| | Decision | Why |
|---|---|---|
| Form | A third mode of `fhsm-gui`, not a new program | The module loading, the call log, the worker thread and the PIN handling exist and are tested; a second program would grow a second copy of each. |
| Selector | The exploration/operator switch becomes a three-way selector: Exploration, Operator, Expert | A switch has two positions. Operator mode keeps every refusal it has today. |
| Layer | Every new call goes through `tools/pkiops`, like the rest | One way of talking to the module; the call log sees everything; the operations are tested without a window. |
| Names | `tools/p11_names.{c,h}`: CKM, CKA, CKR, CKK, CKO names for the window and the call log | A test checks every CKM_* the module's generated header defines against the table, so the two cannot drift (the #61 lesson). |
| Values | The call log still shows no attribute value, PIN or data byte | Expert mode shows values in its own panes, on request; the log's rule is the module's audit rule and does not bend. |
| Writes | Every call that changes the token — set an attribute, create, copy, destroy, change a PIN — asks once, naming the call and the object | The window is for people who know PKCS#11, not for people who never make a mistake. |

## What expert mode shows

Tabs, in the order a person meets them:

1. **Module** — `C_GetInfo`; every slot with `C_GetSlotInfo`; its token with
   the whole of `C_GetTokenInfo` (every flag by name, session counts, memory,
   versions, clock); and the slot's mechanisms with `C_GetMechanismInfo`:
   key sizes and every `CKF_*` flag, by name.
2. **Sessions** — open several sessions, read-only or read-write, on any slot;
   `C_GetSessionInfo` for each (state, flags, device error); log in as user,
   SO or context-specific, log out, close one, close all. `C_SetPIN` (change
   one's own PIN) and `C_InitPIN` (the SO sets the user PIN).
3. **Objects** — `C_FindObjects` with a template typed as text, one
   `NAME = value` per line (built: rows of widgets were the first idea; text
   can be copied, kept and pasted, and the attribute pane writes values the
   same way); every attribute of the selected object, the standard ones by name;
   `C_SetAttributeValue`, `C_CopyObject` with a template, `C_CreateObject`,
   `C_DestroyObject`, `C_GetObjectSize`. Values in hex, with a decoding where
   one exists (boolean, CK_ULONG, class, key type, date, DER name). A sensitive
   value is asked for like any other: the module's refusal is the answer. A
   key's secret values are asked for only when the person ticks *Read secret
   values*: a window that shows a key not marked sensitive should not do so
   by surprise.
4. **Operations** — a mechanism, its parameters (IV, GCM nonce and AAD and tag
   length, PSS hash and salt, OAEP hash and label, ECDH public data, KDF), a
   key, and data from hex or a file; then digest, encrypt, decrypt, sign,
   verify, sign-recover, wrap, unwrap, derive, generate a key or a key pair
   from a template, generate random bytes. Single-part or multi-part.
   *Built* with the parameter typed as text, one field per line, rather than
   a form per family: the families are many, and the text says exactly what
   is sent -- and `raw = ...` sends anything, a malformed parameter on
   purpose included.
5. **Import and export** — a PKCS#12 file (key pair and certificate, under a
   label and CKA_ID chosen by the operator), a certificate, a public key;
   export of a certificate or public key as DER or PEM.

## Stages

1. **Module and sessions.** `p11_names`; `pkiops_module_info`,
   `pkiops_slot_info`, `pkiops_token_details`, `pkiops_mechanisms`;
   `pkiops_session_open`, `_info`, `pkiops_login`, `pkiops_logout`,
   `pkiops_set_pin`, `pkiops_init_pin`. The three-way selector, the Module and
   Sessions tabs. Read-mostly; the only writes are the PINs.
2. **Objects.** The generic attribute reader and writer, template search,
   create, copy, object size. *Built:* `tools/p11_template.{c,h}` (templates
   as typed, values as shown, `tests/test_p11_template.c`, which needs no
   module); `pkiops_find`, `pkiops_attr_read`, `pkiops_attr_read_all`,
   `pkiops_attr_set`, `pkiops_create`, `pkiops_copy`, `pkiops_object_size`
   (`tests/test_pkiops_objects_x.c`); the Objects tab.
3. **Operations.** The mechanism-parameter builders, one family at a time,
   each with a test against FreeHSM's known answers. *Built:*
   `tools/p11_mech.{c,h}`, thirteen families (IV, key wrap, GCM, CCM, CTR,
   ChaCha20-Poly1305, PSS, OAEP, ECDH, EdDSA, ML-DSA and SLH-DSA context,
   HKDF, MAC length) and `raw`, read back field by field by
   `tests/test_p11_mech.c` through structures written again from the
   standard; `pkiops_x_crypt`, `_wrap`, `_unwrap`, `_derive`,
   `_generate_key`, `_generate_pair`, `_random`, and fifteen more optional
   functions in the loader; `tests/test_pkiops_ops_x.c` against SHA-256,
   SP 800-38A CBC and CTR, GCM test case 4, RFC 4231 and RFC 3394; the
   Operations tab.
4. **Import and export.** *Built:* `pkiops_x_import_p12`, `_import_cert`,
   `_import_pubkey` and `pkiops_x_export`. Keys go in as the standard's
   attributes, so any module that takes keys through `C_CreateObject` takes
   them; all the objects of a file or none. `tests/test_pkiops_io_x.c` makes
   RSA, EC and Ed25519 keys and certificates with OpenSSL, imports them,
   signs with them through the module and exports them again byte for byte.
   The Import / export tab. Not done: a chain's other certificates in one go
   (each is imported as a certificate), and a private key's export, which
   the standard leaves to wrapping.

Each stage ends with `make tests` and `make gui-smoke` green in CI and this
document's stage marked done.

## Optional functions

The tools require the functions they always used and fetch the rest when the
module has them. Expert mode's functions are all optional: a module without
`C_GetSessionInfo` still loads, and the one button that needs it says the
module does not implement it. `tests/test_p11_loader.c` compares every new
table slot with `dlsym`, as for the others.

## Not planned

- `C_GetOperationState` / `C_SetOperationState`, `C_WaitForSlotEvent` in a
  loop, `C_GetFunctionStatus` / `C_CancelFunction`: rarely implemented, and the
  window would mostly report `CKR_FUNCTION_NOT_SUPPORTED`.
- Message-based encryption (v3.0 `C_MessageEncrypt*`), until FreeHSM
  implements it.
- Scripting or replaying call sequences. The call log can be copied; a replay
  language is a separate project.
