<!--
Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
SPDX-License-Identifier: Apache-2.0
-->

# `fhsm-gui` — a desktop interface over the PKI tools

A GTK 4 window that does what `fhsm-token`, `fhsm-csr`, `fhsm-ca` and
`fhsm-sign` do, through the same operations (`tools/pkiops`), and shows every
PKCS#11 call it makes as it makes it.

It adds no second way of talking to the module. The command-line tools and the
window call the same functions; `tests/pki_tools_characterize.sh` checked,
byte for byte, that moving the tools onto those functions changed nothing they
print. The design and its stages are in [`fhsm-gui-plan.md`](fhsm-gui-plan.md).

---

## Building and running

```bash
sudo apt install libgtk-4-dev            # once
make PROFILE=all-mechanisms              # for the composite; the other algorithms need no profile
make PROFILE=all-mechanisms gui
FHSM_TOKENS_DIR=~/fhsm-tokens ./tools/fhsm-gui
```

`make gui` is not part of `make all`: the module and the command-line tools do
not depend on GTK, and a server needs neither.

The module is loaded from the path in the window (`./libfreehsm.so` by
default) and can be unloaded and another loaded without restarting. The
environment is the module's, as for any other application: `FHSM_TOKENS_DIR`
says where the tokens are, and a build of your own is unsigned until
`make integrity` signs it. If loading fails with `0x80000002`, the module's
integrity self-test refused to start; the terminal that launched the window
says which of its three reasons applies.

---

## Three modes

A selector at the top chooses between them. All three keep the **Token** and
**Signing** tabs.

**Exploration** (the default) offers every operation with the command line's
defaults, in two more tabs, **Certificates** and **Revocation**. It is for
learning the module and the PKI, and for the exception operator mode refuses.

**Operator** mode replaces those two tabs with three guided ones, **CA**,
**Issue** and **Revoke**, that work for one CA set once, and refuses what the
command line leaves to its user (see below).

**Expert** mode keeps exploration's tabs and puts two more in front,
**Module** and **Sessions**, which call the module's `C_*` functions one at a
time and show what it answers (see below). It is for whoever develops,
integrates or validates a PKCS#11 module, FreeHSM or another.

---

## The tabs, and the commands they correspond to

| Tab | What it does | Command line |
|---|---|---|
| Token | slots, initialise a token, log in and out, keys and certificates on the token and their attributes, generate a key pair or a secret key, delete | `fhsm-token init`, `fhsm-csr keygen --alg`, `fhsm-crypt keygen`, `list`, `show`, `delete` |
| Certificates | request, self-signed root, issue from a request | `fhsm-csr csr`, `fhsm-csr root`, `fhsm-ca issue` |
| Revocation | the revocation database, revoke, publish a CRL, answer an OCSP request | `fhsm-ca revoke`, `crl`, `ocsp-respond` |
| Signing | raw detached signatures and CMS, signed and checked | `fhsm-sign sign`, `verify`, `cms`, `cms-verify` |
| Encryption | encrypt a file for a key on the token or for a certificate; decrypt one | `fhsm-crypt encrypt`, `decrypt` |
| CA, Issue, Revoke | operator mode: the same operations, for one CA | (the same) |

**The algorithm is chosen where a key pair is generated** — the Token tab, and
Create a new CA in operator mode — from the list `fhsm-csr keygen --alg` takes:
the composite, ECDSA P-256 and P-384, RSA-PSS and PKCS#1 v1.5, Ed25519,
ML-DSA-44/65/87. Nothing else asks: every other operation signs with the
algorithm of the key it is given, and the key list shows each key's. The
composite exists only in `all-mechanisms` builds; the others work with the
default profile. CMS uses the key's own digest when it signs, and the one the
structure names when it checks.

The defaults are the tools': a root for 3650 days and serial 1, a certificate
for 365 days or 30 for a delegated OCSP responder, a CRL for 30 days, an OCSP
response for 7. Certificates and requests are read as DER or PEM; output is
written as either where the tools offer both. An issued certificate's serial is
shown with the result — it is 160 random bits, and the number a revocation will
ask for — and **From certificate…** reads it off the file instead of having it
copied by hand.

**Secret keys** are generated from the same list as key pairs: after the
signature algorithms come `aes128` and `aes256`, which encrypt and wrap, and
`hmac`, a 32-byte secret for MACs — all sensitive and never extractable.
Selecting a row shows the object's **attributes** below the list: class,
label and `CKA_ID`, usage, size or curve, allowed mechanisms, whether it is
sensitive or extractable and was generated on the token; for a certificate,
its subject, issuer, serial and validity. A key's value is never read.

**Deleting** starts from a row of the Token tab's list. **Delete…** shows every
object sharing that row's label — a private key, its public half, a
certificate — each with a tick box, and ticks only the one selected: what goes
is the operator's to say. Nothing deleted from a token comes back. Operator
mode refuses to delete the CA's key; `fhsm-crypt delete` does the same work
from the command line, and destroys nothing without `--yes`.

**Encrypting** for an AES key or an `rsa-oaep` pair on the token needs a login;
encrypting for the holder of a certificate does not — it uses only their
public key. Decrypting finds the key from the file and says which one opened
it. The format is CMS AuthEnvelopedData with AES-256-GCM, which `openssl cms`
reads; an existing file is never written over, and a file that does not
authenticate leaves nothing behind ([`FHSM_CRYPT.md`](FHSM_CRYPT.md)).

Recording a revocation needs no login, as with `fhsm-ca revoke`. Checking a CMS
needs neither the token nor a login: the signer's certificate is inside it.

---

## Operator mode

The **CA** tab sets, once: the CA's key, its certificate, its revocation
database, the file where its CRL is published, and the URLs at which that file
is served. **Create a new CA** generates the key pair and the self-signed root
and makes them the CA.

Refused, with no "continue anyway" — whoever needs the exception has
exploration mode and the command-line tools, which are unchanged:

- **Re-initialising a token this window has not seen empty.** It destroys
  every key on it. A token is seen empty when it is listed, logged in, with
  nothing on it: delete what it holds, log out, and re-initialise — the
  confirmation then says the token was empty when last listed.
- **A key label already on the token.** Two objects under one label make every
  later use of the label ambiguous, and the tools refuse to sign with an
  ambiguous label — after the second key exists. Checked on the token at the
  moment of generating, not on the list the window last showed.
- **A certificate without CRL URLs.** It could not be revoked in any way a
  verifier would notice.
- **Issuing while the published CRL is missing, unreadable or expired.** A
  certificate issued then would point at a list verifiers cannot use. So a new
  CA's first act after its root is to publish a CRL, empty if need be.

**Revoke and publish** records the revocation and publishes a new CRL at once:
in operator mode a revocation is not finished until a list says so.

The published CRL's `nextUpdate` is read from the file itself and re-read every
minute. Once less than a third of its validity is left, the CA and Issue tabs
say so; once it has passed, they say that, and issuing is refused until a new
list is published. Nothing about this is stored in the revocation database,
whose format `fhsm-ca` and `fhsm-service` share.

The CA set on the CA tab is not remembered between runs.

---

## Expert mode

The plan and its stages are in
[`fhsm-gui-expert-plan.md`](fhsm-gui-expert-plan.md); its four stages are built.

**Module.** *Read the module* calls `C_GetInfo`, then `C_GetSlotInfo` and
`C_GetTokenInfo` for every slot, and shows every field: versions,
manufacturer, model and serial, session counts against their maximum, PIN
lengths, memory, the token's clock when it has one, and every flag by name
(`CKF_TOKEN_INITIALIZED`, `CKF_USER_PIN_COUNT_LOW`, ...). A bit the standard
does not name is shown as a number; `CK_UNAVAILABLE_INFORMATION` as
*unavailable*. *List mechanisms* calls `C_GetMechanismList` for the slot
chosen, then `C_GetMechanismInfo` for each: name, number, key sizes and
flags. A mechanism the module cannot describe keeps its row, with the
`CKR_*` it returned.

**Sessions.** The tab's sessions are its own, apart from the Token tab's.
`C_OpenSession` opens one, read-only or read-write, on the slot chosen; the
list shows each session's `C_GetSessionInfo` — slot, state (`CKS_*`), flags,
device error — and is read again after every call. A session the module no
longer knows leaves the list. On the selected session: `C_Login` as
`CKU_USER`, `CKU_SO` or `CKU_CONTEXT_SPECIFIC`, `C_Logout`,
`C_CloseSession`; `C_SetPIN` (the PIN of whoever is logged in there, or the
user's in a public session) and `C_InitPIN` (the Security Officer, logged in
there, sets the user PIN). `C_CloseAllSessions` acts on the slot chosen.

**Objects.** The tab acts on the session selected in the Sessions tab, and
says which. *C_FindObjects* searches with the template typed above it — none
finds every object the session can see — and lists each object's handle,
class, key type and label. Selecting one reads every attribute the standard
names, each on its own: what the object has is shown decoded, what the module
refuses is shown by its `CKR_*`, what the object does not have is left out and
counted. *C_GetObjectSize* gives the module's answer for the selected object.
Below, a second template is what *C_SetAttributeValue*, *C_CopyObject* and
*C_CreateObject* send; *C_DestroyObject* needs none.

A template is one attribute per line, `NAME = value`; the `CKA_` prefix may
be left out, `#` starts a comment, and an attribute the standard does not
name is written as its number (`0x80000001 = hex:01`). The value is read as
the attribute's type wants it:

| Attribute | Value |
|---|---|
| a `CK_BBOOL` (`CKA_TOKEN`, `CKA_SENSITIVE`...) | `true` or `false` (also `yes`/`no`, `1`/`0`) |
| a `CK_ULONG` (`CKA_CLASS`, `CKA_KEY_TYPE`, `CKA_VALUE_LEN`...) | a name, `CKO_SECRET_KEY`, or a number, `32` or `0x20` |
| text (`CKA_LABEL`, `CKA_APPLICATION`, `CKA_URL`...) | the text, or `"quoted"` with `\"`, `\\`, `\n`, `\xNN` |
| a date (`CKA_START_DATE`, `CKA_END_DATE`) | `2026-12-14`, or nothing for an empty date |
| `CKA_ALLOWED_MECHANISMS` | `CKM_AES_GCM, CKM_AES_KEY_WRAP`, brackets optional |
| `CKA_EC_PARAMS` | a curve, `P-256` or `secp384r1`, or its OID |
| `CKA_SUBJECT`, `CKA_ISSUER` | `/CN=name/O=organisation`, or the DER in hex |
| anything else | hex: `a1b2c3`, `a1:b2:c3` |

Any attribute also takes `hex:...` and `file:/path` (the file's bytes, up to
1 MiB). The attribute pane writes values the same way, so a line of it can be
pasted into a template. A mistake is refused before anything is sent, with its
line number.

A key's secret values — `CKA_VALUE`, `CKA_SEED`, the private exponent, the
primes and the CRT coefficients — are read only when *Read secret values* is ticked, and
then only if the module gives them: a key marked sensitive answers
`CKR_ATTRIBUTE_SENSITIVE`, shown as such.

**Operations.** On the same session: an operation, a mechanism, its
parameter, and what the operation takes — a key by its handle (*Use the
selected object* takes the Objects tab's), data, a signature, templates. The
tab shows only the fields the operation uses.

| Operation | Calls | Takes |
|---|---|---|
| Digest | `C_DigestInit`, `C_Digest` | data |
| Encrypt, Decrypt | `C_EncryptInit`, `C_Encrypt` ... | key, data |
| Sign, Verify | `C_SignInit`, `C_Sign` ... | key, data (and the signature) |
| Sign, Verify with recovery | `C_SignRecoverInit`, `C_SignRecover` ... | key, data or signature |
| Wrap a key | `C_WrapKey` | wrapping key, key to wrap |
| Unwrap a key | `C_UnwrapKey` | unwrapping key, wrapped key, template |
| Derive a key | `C_DeriveKey` | base key, template |
| Generate a key, a key pair | `C_GenerateKey`, `C_GenerateKeyPair` | one template, or two |
| Random bytes | `C_GenerateRandom` | a length |

With a *part size* above 0, digest, encrypt, decrypt, sign and verify go
through `..Update` with parts of that size, then `..Final`. Data and
signatures are bytes typed as an attribute's: hex, `hex:...`, `"text"`,
`file:/path`.

The mechanism is a name — `CKM_AES_GCM`, or `AES_GCM` — or a number, and
the line under it says which fields its parameter takes. The parameter is
typed as a template is, one field per line:

| Mechanisms | Parameter | Fields |
|---|---|---|
| `*_CBC`, `*_CBC_PAD`, `*_CTS`, `*_OFB`, `*_CFB*`, `CKM_AES_XTS` | the IV | `iv` |
| `CKM_AES_KEY_WRAP`, `_PAD`, `_KWP` | the IV, or none | `iv` |
| `CKM_AES_GCM`, `CKM_AES_GMAC` | `CK_GCM_PARAMS` | `iv`, `aad`, `tag_bits` (128), `iv_bits` |
| `*_CCM` | `CK_CCM_PARAMS` | `nonce`, `aad`, `mac_len` (16), `data_len` (the data's) |
| `*_CTR` | `CK_AES_CTR_PARAMS` | `cb`, `counter_bits` (128) |
| `CKM_CHACHA20_POLY1305` | `CK_SALSA20_CHACHA20_POLY1305_PARAMS` | `nonce`, `aad` |
| `*_PSS` | `CK_RSA_PKCS_PSS_PARAMS` | `hash`, `mgf`, `salt_len` |
| `CKM_RSA_PKCS_OAEP` | `CK_RSA_PKCS_OAEP_PARAMS` | `hash`, `mgf`, `label` |
| `CKM_ECDH1_DERIVE`, `_COFACTOR_DERIVE` | `CK_ECDH1_DERIVE_PARAMS` | `public`, `kdf` (`CKD_NULL`), `shared` |
| `CKM_EDDSA` | `CK_EDDSA_PARAMS`, or none | `ph`, `context` |
| ML-DSA, SLH-DSA | `CK_SIGN_ADDITIONAL_CONTEXT`, or none | `hedge`, `context` |
| `CKM_HKDF_DERIVE`, `CKM_HKDF_DATA` | `CK_HKDF_PARAMS` | `prf`, `extract`, `expand`, `salt` or `salt_key`, `info` |
| `*_GENERAL` | `CK_MAC_GENERAL_PARAMS` | `length` |
| `CKM_KMAC128`, `CKM_KMAC256` | `CK_KMAC_PARAMS` | `length` (32 or 64), `customization`, `key` (the operation's) |

For PSS and OAEP the hash is the mechanism's own (SHA-256 for the bare ones),
the MGF is MGF1 with it, and PSS's salt is the hash's length; each can be
typed. Constants go by name: `hash = CKM_SHA384`, `mgf = CKG_MGF1_SHA384`,
`kdf = CKD_SHA256_KDF`, `hedge = CKH_DETERMINISTIC_REQUIRED`. ECDH's `public`
is the peer's `CKA_EC_POINT`, which the Objects tab shows as `hex:...` ready
to paste. EdDSA, ML-DSA and SLH-DSA send no parameter when no field is
typed. And for any mechanism, `raw = ...` sends those bytes as the whole
parameter: for a family the table does not list, or to see what the module
does with a parameter that is wrong on purpose.

What comes out is shown in hex — a decryption's too: expert mode shows what
the module gives — with the parameter as it was sent, by lengths and
constants; *Save output...* writes the bytes to a file. A verification says
*valid*, or the module's `CKR_SIGNATURE_INVALID` (`CKR_SIGNATURE_LEN_RANGE`
for a signature of the wrong length). The call log gives byte
counts, never the bytes.

**Import / export.** On the same session, import:

- **a PKCS#12 file** — its key as a private and a public key object, and
  its certificate, under one label and one `CKA_ID`; the password is asked
  in the tab and never shown or logged;
- **a certificate**, DER or PEM;
- **a public key**, a SubjectPublicKeyInfo, DER or PEM.

Keys go in as the standard writes them — RSA by its eight components, EC by
`CKA_EC_PARAMS` and its scalar, Ed25519 and Ed448 by their RFC 8032 bytes,
ML-DSA by its bytes and `CKA_PARAMETER_SET` — through `C_CreateObject`. An
empty *ID* gives the objects the SHA-1 of the public key, the usual
Subject Key Identifier, so a key and its certificate find each other.
*On the token*, *Sensitive* (ticked) and *Extractable* (not ticked) set
`CKA_TOKEN` and the private key's `CKA_SENSITIVE` and `CKA_EXTRACTABLE`.
All the objects or none: when the module refuses one, those made before it
are destroyed again. A file's other certificates, of the chain, are counted
and not imported.

Export writes a certificate (its `CKA_VALUE`) or a public key (a
SubjectPublicKeyInfo built from its attributes, or a private key's
`CKA_PUBLIC_KEY_INFO` when the module gives one), DER or PEM. A private or
a secret key is not exported: it leaves a module wrapped, with the
Operations tab's *Wrap a key*.

What expert mode does not do on the module's behalf: interpret, retry, or
refuse. It asks once before every call that changes the token — `C_SetPIN`,
`C_InitPIN`, `C_SetAttributeValue`, `C_CopyObject`, `C_CreateObject`,
`C_DestroyObject`, and the operations that make a key — and before
`C_CloseAllSessions`, naming the call; the module's answer, refusal
included, is the result.

Two things a person meets, and which are the standard's, not the window's:

- **A login belongs to the token.** Logging in or out on an expert session
  does it for every session on the token, the Token tab's included.
- **`C_CloseAllSessions` closes every session on the slot**, the Token tab's
  included. The window notices that one, logs the Token tab out and says so.

The PINs are handled as the Token tab's are: copied out of the field, the
field cleared at once, the copy wiped as soon as the module has answered, and
never in the call log. An empty PIN field passes no PIN, for a token with a
protected authentication path.

The call log follows the same rule in every mode. Expert mode shows more of
what a module answers — in its own panes, and on request — never more of what
went in. A template's attribute types are logged; its values, the labels and
IDs among them, are not.

---

## The PIN

Typed into a password field, copied into a buffer the program owns, the field
cleared at once, and the buffer wiped (`OPENSSL_cleanse`) as soon as
`C_Login` has answered. The PIN is never an argument, never in the environment,
never written anywhere, and never in the call log.

That is weaker than the module's own handling, and said here rather than
discovered: GTK may copy what is typed internally, and the password field's
buffer is locked against swapping only if `RLIMIT_MEMLOCK` has room left.
Once a FreeHSM module is loaded it usually has none — its secure heap is sized
to the whole default limit — and GTK prints
`couldn't lock 16384 bytes of memory` and carries on with ordinary memory.

---

## The call log

The right-hand pane lists every PKCS#11 call: the function, a summary of its
arguments, the return value by name, and how long it took. It shows handles,
slots, mechanisms, attribute **types** and byte counts — never a PIN, its
length, or any attribute value. `tests/test_pkiops.c` logs in with distinctive
PINs and fails if either appears in any record.

---

## Where the window differs from the command line

- **Revoking asks for confirmation.** The command line trusts its user; a
  window asks once, because the revocation is not undone from there.
- **Re-initialising a token asks for confirmation** where `fhsm-token init`
  wants `--force`, and operator mode allows it only for a token it has seen
  empty. Each PIN is typed twice, and
  all four fields are cleared as soon as they are read. The PIN lengths are
  checked against the token's own bounds, as the tool checks them.
- **A new revocation database is never written over an existing file**, even
  if the save dialog offered to replace it.
- **Every file is written to a temporary name and renamed into place**, so a
  web server reading the published CRL while it is replaced sees the old list
  or the new one, never part of either.
- **A signing or verification whose input fails part way is still ended**
  (`C_SignFinal`, `C_VerifyFinal`, result discarded). The session outlives the
  operation here, and one left active would refuse the next.
- **One module, one session at a time.** Unloading closes the session and
  finalises the module. The library is not `dlclose`'d: a module, or the
  libcrypto under it, may have registered handlers to run at process exit.
  A second FreeHSM build loaded afterwards shares that libcrypto's secure heap,
  which the module adopts once the kernel shows it locked.

---

## What it does not do

- **Verify a composite signature made outside FreeHSM's code.** As for the
  command-line tools, nothing off the shelf validates the composite algorithm
  yet; `openssl crl -text` and `openssl x509 -text` read the structures, and
  stop at the signature.
- **Run without a display.** It is a desktop tool. The operations are tested
  through `tests/test_pkiops.c` and the command-line tools; the window itself
  by `make gui-smoke` (`tests/gui_smoke.sh`), which starts it under a virtual
  display, closes it with `app.quit` — the action behind Ctrl+Q — and fails on
  any GTK or GLib CRITICAL or WARNING. CI runs it in the `gui-smoke` job.
