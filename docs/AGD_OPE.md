# FreeHSM C --- Operational User Guidance (CC EAL4+ AGD_OPE.1)

> **Not certified.** FreeHSM is built to the
> requirements of FIPS 140-3 Level 1 and Common Criteria EAL4+, and documented
> with their methodologies. A
> certificate costs more than this project will ever have, and that cost is
> exactly the barrier that keeps public bodies, universities and developing
> countries away from auditable cryptography. What a certificate attests,
> discipline can make verifiable — by anyone, at no cost.
>
> This document is an evaluation deliverable and is written, as the methodology
> requires, as though a certificate existed. Read "certified" throughout as
> "the configuration this module is built to". It is published as a worked
> example, not as part of a submission.

**TOE :** FreeHSM Cryptographic Module (the version you built ; `v1.0.0-FIPS`
in earlier drafts was a placeholder and never existed as a release)
**Audience :** Security Officer (SO) and User operators of an installed TOE
**Prerequisites :** the TOE has been installed and brought to the secure operational state per `docs/AGD_PRE.md`

This document tells operators which services they may call, what arguments are accepted, what each error means, and how to respond when things go wrong. Read it once before first use ; keep it within reach during operations.

---

## 1. Roles & responsibilities

| Role          | Identifier  | Allowed services                                                                |
|---------------|-------------|---------------------------------------------------------------------------------|
| Security Officer (CO) | `CKU_SO`    | `C_InitToken`, `C_InitPIN`, `C_SetPIN` (own), audit review                |
| User                  | `CKU_USER`  | `C_GenerateKey`, `C_GenerateKeyPair`, `C_Encrypt`/`Decrypt`, `C_Sign`/`Verify`, `C_Digest`, `C_DeriveKey`, `C_Wrap`/`Unwrap`, `C_SetPIN` (own) |

Anonymous (pre-login) services :

| Service          | Purpose                              |
|------------------|--------------------------------------|
| `C_Initialize`   | Module bring-up (called once per process) |
| `C_GetInfo`      | Module identity                     |
| `C_GetSlotList`  | Enumerate slots                     |
| `C_GetSlotInfo`  | Slot status                         |
| `C_GetTokenInfo` | Token status (incl. PIN counters)   |
| `C_OpenSession`  | Open a session for login            |
| `C_CloseSession` | Close a session                     |
| `C_GetMechanismList` | List dispatchable CKM_*         |
| `C_GetMechanismInfo` | Per-mechanism flags & key range |

## 2. Common operator workflow

```c
#include <pkcs11.h>

CK_FUNCTION_LIST_PTR p11;
C_GetFunctionList(&p11);          /* loaded from libfreehsm.so */
p11->C_Initialize(NULL);          /* triggers integrity check + KAT  */

CK_SESSION_HANDLE s;
p11->C_OpenSession(slot, CKF_RW_SESSION|CKF_SERIAL_SESSION,
                    NULL, NULL, &s);
p11->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR)pin, strlen(pin));

/* ... call C_GenerateKey, C_Encrypt, etc. ... */

p11->C_Logout(s);                  /* zeroizes DEK in this session   */
p11->C_CloseSession(s);
p11->C_Finalize(NULL);
```

After `C_Finalize` the process must not call any other `C_*` function until a new `C_Initialize`. Doing so returns `CKR_CRYPTOKI_NOT_INITIALIZED (0x190)`.

End every thread that called the module before `C_Finalize` and `dlclose`. OpenSSL keeps memory for each thread and releases it when the thread ends: a thread that ends after the library is unloaded makes it read memory already freed, which can crash the process.

## 3. Mechanism selection guidance

Pick mechanisms from the **approved set** listed in `docs/MECHANISMS.md` and `docs/FIPS_140_3.md` §4. The mapping below summarises the canonical choice per use case.

| Use case                              | Recommended mechanism                  |
|---------------------------------------|----------------------------------------|
| Symmetric encryption at rest          | `CKM_AES_GCM` (96-bit IV, 128-bit tag) — **not** `CKM_AES_CBC_PAD`, see §3.1 |
| Symmetric encryption in transit       | `CKM_AES_GCM` or `CKM_AES_CCM`         |
| Symmetric authentication              | `CKM_SHA256_HMAC` or `CKM_AES_CMAC`    |
| Streaming MAC (large messages)        | `CKM_SHA256_HMAC`, `CKM_AES_CMAC` or `CKM_KMAC128` / `CKM_KMAC256` in parts (`C_SignUpdate`). The two KMAC mechanisms have the values of the PKCS#11 v3.3 draft; PKCS#11 v3.2 has none. Use a key of at least 128 bits with KMAC128 and 256 bits with KMAC256. |
| Storage encryption by sector or block | `CKM_AES_XTS` with a `CKK_AES_XTS` key, the tweak naming the sector — confidentiality only, see §3.1 |
| Asymmetric signature (classical)      | `CKM_SHA384_RSA_PKCS_PSS` or `CKM_ECDSA_SHA384` |
| Asymmetric signature (PQ)             | `CKM_ML_DSA` (parameter set ML-DSA-65) |
| Asymmetric signature (PQ, pre-hash)   | `CKM_HASH_ML_DSA_<hash>`, or `CKM_HASH_ML_DSA` when the caller hashes |
| Hash-based signature, verification    | `CKM_HSS` (RFC 8554, SP 800-208) with a `CKK_HSS` public key imported by `C_CreateObject`. Verification only: HSS signing is stateful and the module does not sign. Strict mode offers it where OpenSSL's provider has LMS (OpenSSL 3.6+, `enable-lms`) only. |
| Asymmetric signature (hybrid)         | **Withdrawn.** `CKM_HYBRID_ED25519_ML_DSA_65` was de-advertised on 2026-09-24 (#17): the two components signed the bare message and the results were concatenated, so the Ed25519 half lifts out as a valid standalone signature — the non-separability failure draft-ietf-lamps-pq-composite-sigs §2.2 exists to prevent. `CKM_COMPOSITE_MLDSA65_ED25519` replaces it and is available in the `all-mechanisms` profile only. |
| Key encapsulation (classical)         | `CKM_ECDH1_DERIVE` over P-256/384; X25519/X448 through the same mechanism with a `CKK_EC_MONTGOMERY` key, in the `all-mechanisms` profile with `FHSM_INTEGRITY_ALLOW_UNSIGNED=1` only (the OpenSSL FIPS provider a signed module loads has neither curve). PKCS#11 defines no `CKM_X25519_DERIVE`. |
| Key encapsulation (PQ)                | `CKM_ML_KEM` (parameter set ML-KEM-768) |
| Key encapsulation (hybrid)            | **Withdrawn.** `CKM_HYBRID_X25519_ML_KEM_768` was de-advertised on 2026-09-24 (#17); no standards body specifies this construction. Use `CKM_ML_KEM` and a classical exchange separately if you need both. |
| Password-based KEK derivation         | `CKM_PKCS5_PBKD2` with ≥ 200 000 iter  |
| Key derivation in a protocol          | `CKM_HKDF_DERIVE` (SHA-256+)           |

A module built with `PROFILE=nist-approved-only` does not offer the non-approved mechanisms at all (e.g. `CKM_MD5`, `CKM_DES3_CBC`, `CKM_RSA_PKCS`): they are absent from `C_GetMechanismList`, and every call that names one returns `CKR_MECHANISM_INVALID (0x70)`. Earlier revisions of this guide said `FHSM_RV_FIPS_NOT_APPROVED (0x80000003)`; no PKCS#11 call returns that code for a mechanism. Strict mode (§7bis) does the same in an `all-mechanisms` build.

### 3.1 Approved is not the same as safe for your use case

Two mechanisms in the approved set carry a caveat that FIPS approval does not
express, because approval is about the algorithm and the caveat is about the
protocol you build with it. Both are usable and neither is a defect in the
module; the choice belongs to you.

**`CKM_AES_CBC_PAD` is a padding oracle.** Decryption tells the caller whether
the PKCS#7 padding was well-formed — `CKR_OK` when it was, `CKR_ENCRYPTED_DATA_INVALID`
when it was not. That single bit, repeated over chosen ciphertexts, recovers
plaintext byte by byte (Vaudenay 2002; POODLE, CVE-2014-3566). It is inherent:
CBC-PAD carries no authentication tag, so there is no way for `C_Decrypt` to
distinguish "corrupted" from "not for you" without saying which, and returning
garbage plaintext instead would be worse for every honest caller.

Measured on this module: 99.6% of corrupted ciphertexts are refused, and the
0.4% that decrypt are the ones whose random final block happens to carry valid
padding — the theoretical rate for any correct implementation. The module is
behaving as specified. The exposure is in the protocol.

> **Use `CKM_AES_GCM` or `CKM_AES_KEY_WRAP` wherever an attacker can submit
> ciphertexts of their choosing and observe whether decryption succeeded.**
> `CKM_AES_CBC_PAD` is appropriate for data you decrypt for yourself — a
> file at rest, a backup — where no adversary drives the decryption.

**`CKM_AES_CBC` and `CKM_AES_CTR` provide no integrity at all.** No oracle,
because there is no padding to check, but also no detection of tampering: a
flipped ciphertext bit becomes a flipped plaintext bit under CTR, silently.
Pair them with `CKM_SHA256_HMAC` over the ciphertext (encrypt-then-MAC,
RFC 7366) or use `CKM_AES_GCM`, which does both in one pass. The same holds
for `CKM_AES_OFB`, the CFB modes, `CKM_AES_CTS` and `CKM_AES_XTS`, and for
`CKM_CHACHA20` without Poly1305: `CKM_CHACHA20_POLY1305` is the
authenticated form.

See R2 in `docs/PKCS11_CHECK_FINDINGS.md` for the measurement, and
`tests/test_cbc_pad_oracle.c` for the regression guard.

### 3.2 Through `p11-kit server`, fewer mechanisms reach the module

An application that reaches the token through `p11-kit server` and
`p11-kit-client.so` sees only the mechanisms p11-kit's RPC layer knows how to
carry. The module is not involved: a call p11-kit does not carry is refused
with `CKR_MECHANISM_INVALID` before it leaves the client, and the audit log
records nothing.

What crosses depends on the p11-kit version (checked 2026-09-30):

| p11-kit | post-quantum mechanisms carried |
|---|---|
| 0.26.5 and earlier (every release to date) | none |
| `master` since 2026-09-08 (PR #745, commit `63c7bc4f`) | `CKM_ML_KEM`, `CKM_ML_DSA`, `CKM_SLH_DSA` and their key-pair generators, HashML-DSA and HashSLH-DSA |
| any version | not `CKM_COMPOSITE_MLDSA65_ED25519` |

So until a p11-kit release after 0.26.5, remote access is for RSA, ECDSA, AES
and HMAC. The composite stays out even then: its code point is
vendor-defined, and p11-kit carries mechanisms it names. A change that carries
every mechanism taken without a parameter, the composite included, is proposed
upstream as p11-kit PR #779 and is not merged. Issue #778, which reported the
limit, was closed as completed on 2026-09-18 by #745.

Check what your installed p11-kit carries rather than relying on this table;
`docs/P11_KIT_REMOTING.md` has the measurement and the setup.

## 4. Security advice (operator-actionable)

### 4.1 PIN management

- The module accepts PINs of **4 to 64 octets** (`FHSM_PIN_MIN_LEN` and `FHSM_PIN_MAX_LEN`, compile-time; `C_GetTokenInfo` reports the same bounds in `ulMinPinLen` and `ulMaxPinLen`). Four is a floor, not advice: use at least 8, and for High-Value-Asset (HVA) deployments at least 12 with mixed case, digits and punctuation. Earlier revisions of this guide said the module enforced 8; it never did.
- Never reuse a PIN across slots. The exponential-throttle defense is per-slot.
- After **5 consecutive failures**, the role is locked. The User PIN is unlocked by the SO via `C_InitPIN`. **A locked SO PIN cannot be unlocked:** `C_InitToken` on an initialised token asks for the current SO PIN and answers `CKR_PIN_LOCKED` too (`fhsm-token init --force` goes through the same call). The way back is a backup of `{tokens_dir}/slot{N}.tok` taken before the lockout (§4.5), or removing that file and initialising a new, empty token. Plan the SO PIN's custody accordingly.

### 4.2 Throttle handling (transient delay)

After a failure, the next PIN attempt --- `C_Login`, `C_InitToken` on an
initialized token, or a `CKU_CONTEXT_SPECIFIC` re-authentication --- waits
until the delay has passed (500 ms, doubling with each further failure, at most
60 s), then examines the PIN. The call takes longer; it does not fail.

Up to 2.5.0 such an attempt returned `FHSM_RV_PIN_THROTTLED (0x80000004)`
instead, and the client was expected to sleep and retry. Since the delay is
re-imposed each time the token is loaded, a command-line client, which loads
the token and presents the PIN a few milliseconds later, was refused every
time: after one wrong PIN the correct one no longer worked in a new process.
The code is no longer returned by a PIN attempt.

Repeatedly hammering through the throttle does not change the outcome. The
failure **count** is persisted in the token file, so a restart does not reset
it, and on load the delay is re-imposed from that count — restarting is not a
way to skip a wait that was earned.

The deadline itself is **not** persisted, and this is a correction. It used to
be, in the `CLOCK_MONOTONIC` domain, so that `date -s` could not shorten a
cooldown. That reasoning was sound; its consequence was not examined.
`CLOCK_MONOTONIC` restarts at boot and the file does not, so a deadline written
after thirty days of uptime was still thirty days in the future when the next
boot read it: **a 500 ms cooldown became a 29.8-day refusal of the correct
PIN**, reported as `PIN_THROTTLED` with nothing to explain it. The same shape as
the unseal defect in §"TPM sealing" below — a routine event locking out an
operator who had done nothing wrong. The delay is now derived from the count
instead of stored, capped at 60 000 ms as documented, and `date -s` still
changes nothing.

If you are running a build from before this correction and a token reports
`PIN_THROTTLED` for far longer than 60 seconds, that is this defect. The
cooldown clears once the machine has been up as long as the boot that wrote it;
upgrading and reloading the token clears it immediately.

### 4.2b Where the audit log lives

**Do not put the audit log on `tmpfs`, and check rather than assume.**

The log's guarantee is that a line is durable before the operation it records
returns — see `docs/AUDIT_DURABILITY.md`. On a volatile filesystem `fdatasync`
returns immediately without a barrier, so the guarantee is silently absent:
nothing errors, nothing is logged about it, and the log looks entirely normal
until a power loss takes the last of it.

This is easy to do by accident. `/tmp` is `tmpfs` by default on current Debian,
and `FHSM_AUDIT_LOG` can point the log somewhere other than the tokens
directory. The symptom is a log that is implausibly fast:

```
make tests/bench_fsync_floor
./tests/bench_fsync_floor /var/lib/freehsm       # where the log will live
```

This is the shortest check and it involves no module: one append, one
`fdatasync`, repeated. It names the filesystem it measured, prints the
distribution, and **exits non-zero if the barrier returned too fast to have
reached stable storage.** Use its exit status in a provisioning script; a
message an operator has to read is a message an operator can miss.

```
  filesystem   ext4 on /dev/sdc (/sessions)
  min             2.058 ms
  p50             2.553 ms
  ...
```

versus, on `tmpfs`:

```
  NOT A DURABILITY MEASUREMENT.
  A barrier that returns in 0.000 ms did not reach stable storage -- this is
  tmpfs, where fdatasync is a no-op.
```

A durable barrier costs milliseconds on the storage measured so far.
Microseconds mean no barrier happened. `tests/bench_audit_rate` measures the
same thing through the module if you want the log's own cost as well, but the
floor tool is the one to run first — it fails for one reason only.

**A stream gets no barrier at all, by design.** If `FHSM_AUDIT_LOG` names
something that is not a regular file — `/dev/null`, a FIFO read by a log
collector — the module writes each line to it as given and makes nothing
durable; `C_Initialize` says so on stderr. Durability is then the reader's
responsibility. Up to 2.10.0 the module took a barrier on the stream anyway,
`fdatasync` failed there, and the module stopped at its first event.

**Switching the log off** is `FHSM_AUDIT=off`, and only a module compiled with
`-DFHSM_AUDIT_MANDATORY=0` accepts it; the default build refuses to start
(`docs/AUDIT_DURABILITY.md`). §8 forbids it in the certified configuration.
A module whose log is off, or on a stream (`/dev/null`, a FIFO), says so in
the library description `C_GetInfo` returns, which `pkcs11-tool --show-info`
and `fhsm-token info` print: `FreeHSM C - AUDIT OFF`, or
`FreeHSM C - TEST, AUDIT OFF` under the integrity bypass. The note on
stderr at start-up is still printed, but stderr is easily lost.

The same caution applies to a hypervisor that acknowledges barriers without
honouring them; VirtualBox's host I/O cache does exactly that, and **no tool
here can see through it.** A hypervisor that lies produces a plausible
millisecond figure and no warning of any kind. If the guarantee matters,
the storage has to be trusted at a level below this module.

### 4.2c The log is a set of files, not one file

Each opening of the module creates its own log, `audit.log.NNNNNN`, because a
hash chain has exactly one author: two processes sharing one file each resumed
the chain from its tail and each believed itself the successor of the same
line, which destroyed it. Two ordinary tools running at once were enough.

For you this means:

```
freehsm-audit verify /var/lib/freehsm/audit  <audit_key_hex>
```

A directory verifies every numbered log in it, **and reports holes in the
numbering**. A hole means a file was removed: each remaining chain still
verifies on its own, so the numbering is the only thing that shows the
deletion. Missing numbers at the *end* leave no hole — that is the same
end-of-log truncation described in §4.3, not a new weakness.

Two consequences to plan for:

* **A restart leaves a new file.** A daemon restarted three times leaves three
  logs. Archive the set, not the file.
* **Between two files, only the timestamp orders events.** Inside a file `seq`
  is authoritative; across files you are merging on `ts`, which is wall-clock
  and can be moved by anyone who can set the clock. Take that into account when
  reconstructing an incident across a restart.

### 4.3 Audit log review

> **The audit log is produced, and the chain is verifiable.** The warning that
> stood here — that no log was written and the control could not be relied on —
> no longer applies. `C_Initialize` opens the log, the chain survives restarts,
> a failed write latches the module into `ERROR`, and both verifiers detect a
> modified, deleted, inserted or reordered record.
>
> Since 2.11.0 a result does not leave the module before its line is durable:
> if the write or its `fdatasync` fails, the call that wrote it fails with
> `CKR_FUNCTION_FAILED` and hands nothing over (no signature, plaintext, key
> value, or `CKR_OK` for a verification), and the module enters `ERROR`. Every
> call that hands a result over writes a line, multi-part operations and MAC
> verifications included; a key value read in clear writes `key_value_read`,
> a generated key `generate_key` or `generate_keypair`, and the digest of a
> key (`C_DigestKey`) `digest`.
>
> Three limits remain, and an operator should know them before relying on this:
>
> 1. **A log truncated at the end is not detected**, and cannot be from the file
>    alone: what remains is a shorter chain that verifies perfectly, which is
>    indistinguishable from a log that stopped there. Mitigate by archiving
>    (step 3 below) and by comparing the archived record count over time — a
>    `seq` that goes backwards between two archives is the signal.
> 2. **A start-up integrity or KAT failure is not logged.** The log is opened
>    after the crypto layer, because chaining an entry needs HMAC. If the
>    self-test fails, the primitives that would authenticate the entry are the
>    ones that just failed. The module latches `ERROR` and refuses everything,
>    so the condition is observable — but the reason will not be in the log.
>    Read the process's stderr and `C_GetTokenInfo` flags in that case.
> 3. **The chaining key does not defend against a live root.** Sealed to the
>    TPM it resists an attacker who takes the disk or changes the boot chain;
>    it is unsealed into process memory to be used at all. See §4.4.

The audit logs live at `{tokens_dir}/audit.log.NNNNNN`, one per opening of the
module (§4.2c), or at `$FHSM_AUDIT_LOG.NNNNNN` when that variable names a
regular file; each is HMAC-chained. The SO MUST :

1. Periodically (recommended : weekly) verify the chain with the supplied
   verifier. Note the syntax: `verify` is a subcommand, and the 32-byte audit
   key is a required argument — the binary is `freehsm-audit`, and no
   `freehsm-audit-verify` exists.
   ```bash
   freehsm-audit verify /var/lib/freehsm <audit_key_hex_64>
   ```
2. Investigate every `login_fail` and `login_locked` event, every
   `state_transition` with `"to":"ERROR"` (its `reason` says what latched the
   module), every `key_value_read`, every `store_zero_key` (§4.5b), every
   `store_dek_repaired` (§4.5c), and runs of `verify` lines refused with
   `CKR_SIGNATURE_INVALID` (`0xc0`) or `CKR_SIGNATURE_LEN_RANGE` (`0xc1`, a
   wrong length): forged MACs or signatures being tried.
   `login_throttled` and `integrity_fail` are defined but no longer written: a
   PIN attempt waits out its delay instead of being refused (§4.2), and a
   start-up integrity failure happens before the log is open (limit 2 above).
3. Archive monthly logs to immutable storage (WORM bucket, append-only volume) per the site's retention policy.

A broken chain is a **critical security event** : the on-disk log has been
tampered with by someone with write access to the audit directory. The verifier
names the first line at fault and what it found — an altered record, a
`prev_hmac` that does not follow, or a `seq` out of step. Take the system
offline and follow the incident response procedure (`SECURITY.md`).

### 4.4 The audit key

The chain is authenticated by a 32-byte key, provisioned on first start and
recovered afterwards. It is **not** derived from the token DEK: that would make
the log writable only while logged in, and `login_fail` and `login_locked` —
events step 2 above tells you to investigate — would never be recorded.

| Where it lives | When |
|---|---|
| `{tokens_dir}/audit.key.tpm`, sealed | `FHSM_TPM_SEALING=1` and a TPM is present |
| `{tokens_dir}/audit.key`, mode 0600 | otherwise |

The module refuses to start rather than degrade quietly:

* a key file readable by group or others is refused — a chaining key everyone
  can read is a chain everyone can forge ;
* a sealed blob that will not unseal is refused, rather than replaced by a
  fresh key that would silently start a second chain in the same file ;
* sealing requested and unavailable is refused, rather than falling back to a
  key in the clear.

To verify a log you need that key. Read it with `xxd -p -c 32
{tokens_dir}/audit.key` on the host, or unseal it there. **A log archived
without its key cannot be verified later** — archive the two separately, and
never on the same medium.

### 4.5 Token backup

Token files are encrypted at rest under the operator PIN(s). Backups are therefore as safe as the PIN strength, **but only if the backup retains the same access controls** :

- Use `cp --preserve=mode,ownership,timestamps` (or `rsync -a`).
- Store backups on encrypted media (LUKS, GCM-encrypted tar, KMS-sealed envelope).
- Back up the audit logs with the token files, and the audit key (§4.4) separately from both: the chain is authenticated by that key, not by anything in the token file, so a log is verifiable only as long as its key survives.

### 4.5b Store under a zero key

Up to 2.5.0 a wrong PIN could leave a token's objects encrypted under a key
of 32 zero bytes. Anyone able to write the token file can also make such a
store, so from 2.12.0 a login does not load one. The PIN still opens the
token, but its objects are missing, nothing can be added to them, and the
file is not changed. The audit log has a `store_zero_key` line saying
`refused`, and stderr a warning with the token's full serial number
(`C_GetTokenInfo` has room for its first 16 characters only).

Recover the store only if this token was used with 2.5.0 or earlier and has
not been opened with the right PIN since. Otherwise treat the file as
tampered with, and restore a backup.

1. Copy the token file somewhere safe.
2. Log in once, as the user, with the serial number from the warning:
   ```bash
   FHSM_RECOVER_ZERO_KEY_STORE=FHSM-0123456789abcdef \
     pkcs11-tool --module /path/to/libfreehsm.so --login -O
   ```
   The objects are loaded and encrypted under the token's own key again.
   Do not set the variable anywhere permanent.
3. Check that every object listed is one of yours. `CKA_TRUSTED` is cleared
   on all of them: the SO sets it again where it belongs.
4. Replace the keys. Whoever read the file while it was in that state could
   decrypt them.

### 4.5c Store under a damaged key

From 2.6.1 to 2.11.0, with OpenSSL before 3.5.10 (or 3.6 and 4.0 releases
without the same fix), refusing a damaged `CKM_AES_KEY_WRAP_KWP` blob in
`C_UnwrapKey` could clear 8 bytes of the token's key in memory. The next change
saved the store under that key: the PIN still opened the token, and a search
answered `CKR_USER_NOT_LOGGED_IN`.

From 2.12.0 the next login recovers such a store, with nothing to set. The audit
log has a `store_dek_repaired` line, and stderr a warning. Copy the token file
before that login.

The same 8 bytes could be the start of a key's value instead. Nothing records
it, and the value cannot be recovered. After a `store_dek_repaired` line, or if
an application unwrapped blobs from outside with an affected version, check that
each key still works against its public key, its check value or a known result,
and restore from a backup those that do not.

### 4.6 Logout discipline

After every operation sequence :

```c
p11->C_Logout(s);
p11->C_CloseSession(s);
```

`C_Logout` zeroizes the DEK in process memory. `C_CloseSession` zeroizes the session-local key buffers. Failing to log out *does not* leak material on a process crash (the secure heap is process-local), but it does leave the audit trail with an unclosed session.

**Since v2.3.0 the module enforces the login rules of PKCS#11 §5.6.** The SO and the USER cannot hold the token at the same time: provisioning a token -- `C_Login` as SO, `C_InitPIN`, then working as USER -- needs a `C_Logout` between the two logins, or `C_Login` answers `CKR_USER_ANOTHER_ALREADY_LOGGED_IN`. Before v2.3.0 the second login silently took the token over. An SO login is refused while a read-only session is open (`CKR_SESSION_READ_ONLY_EXISTS`), and a read-only session cannot be opened while the SO is logged in (`CKR_SESSION_READ_WRITE_SO_EXISTS`). Closing the last session logs the token out, and the audit log records it as a logout.

## 5. Service reference (selected)

### 5.1 `C_GenerateKey` (AES-256)

```c
CK_MECHANISM mech    = { CKM_AES_KEY_GEN, NULL, 0 };
CK_OBJECT_HANDLE key = 0;
CK_ULONG keylen      = 32;
CK_BBOOL true_       = CK_TRUE;
CK_ATTRIBUTE templ[] = {
    { CKA_VALUE_LEN, &keylen, sizeof(keylen) },
    { CKA_TOKEN,     &true_,  sizeof(true_)  },   /* persist */
    { CKA_ENCRYPT,   &true_,  sizeof(true_)  },
    { CKA_DECRYPT,   &true_,  sizeof(true_)  },
};
p11->C_GenerateKey(s, &mech, templ, 4, &key);
```

Returns `CKR_OK` and a non-zero `key` handle. The key material lives in the secure heap until the slot is logged out.

### 5.2 `C_Encrypt` (AES-GCM)

```c
CK_GCM_PARAMS gcm = {
    .pIv      = iv,   .ulIvLen      = 12,
    .pAAD     = aad,  .ulAADLen     = sizeof(aad),
    .ulTagBits = 128,
};
CK_MECHANISM mech = { CKM_AES_GCM, &gcm, sizeof(gcm) };

p11->C_EncryptInit(s, &mech, key);
p11->C_Encrypt(s, plaintext, plen, ciphertext, &clen);
```

`clen` on entry is the output buffer capacity ; on exit it is the actual ciphertext length (plaintext length + 16 for the tag). For multi-part processing, use `C_EncryptUpdate`/`C_EncryptFinal`. With `CKM_AES_CCM`, all the output comes from `C_EncryptFinal`, and `ulDataLen` must be the exact length of the message: see `docs/MECHANISMS.md`.

With `C_EncryptMessage`, prefer the IV generator `CKG_GENERATE`. The counter generators start again at zero in each process, and an IV must never be used twice with the same key: see `docs/MECHANISMS.md`.

### 5.3 `C_Sign` (ECDSA-P-384 + SHA-384)

```c
CK_MECHANISM mech = { CKM_ECDSA_SHA384, NULL, 0 };
p11->C_SignInit(s, &mech, priv_key);
p11->C_Sign(s, msg, msg_len, sig, &sig_len);
```

## 6. Error response

| `CK_RV` (hex) | Symbol                          | Operator action                                                |
|---------------|---------------------------------|----------------------------------------------------------------|
| `0x00`        | `CKR_OK`                        | continue                                                       |
| `0x05`        | `CKR_GENERAL_ERROR`             | check syslog ; if recurring, contact vendor                    |
| `0x06`        | `CKR_FUNCTION_FAILED`           | if every call now answers this, the module is in its ERROR state (below): do not retry, read the audit log's last `state_transition` and restart. Otherwise retry once ; if it persists, file a support ticket |
| `0x60`        | `CKR_KEY_HANDLE_INVALID`        | handle expired (session closed?) ; restart sequence            |
| `0x70`        | `CKR_MECHANISM_INVALID`         | not in `C_GetMechanismList` ; pick approved mechanism          |
| `0xA0`        | `CKR_PIN_INCORRECT`             | retry with correct PIN ; mind the throttle                     |
| `0xA4`        | `CKR_PIN_LOCKED`                | call SO to unlock with `C_InitPIN`                             |
| `0xB3`        | `CKR_SESSION_HANDLE_INVALID`    | open a fresh session                                           |
| `0x101`       | `CKR_USER_NOT_LOGGED_IN`        | `C_Login` first                                                |
| `0x190`       | `CKR_CRYPTOKI_NOT_INITIALIZED`  | `C_Initialize` first ; do NOT call after `C_Finalize`          |
| `0x80000001`  | `FHSM_RV_KAT_FAILED`            | **Critical** : module halted ; do not reuse ; reinstall        |
| `0x80000002`  | `FHSM_RV_INTEGRITY_FAILED`      | **Critical** : binary tampered ; reinstall from verified bundle |
| `0x80000003`  | `FHSM_RV_FIPS_NOT_APPROVED`     | switch to an approved mechanism                                |
| `0x31`        | `CKR_DEVICE_MEMORY`             | secure heap or object store full : reduce key inventory or raise `secure_heap_kb` (AGD_PRE). Up to 2.10.0 this was `0x131` |
| `0x80000004`  | `FHSM_RV_PIN_THROTTLED`         | no longer returned by a PIN attempt since 2.5.1 : the attempt waits out the delay (§4.2). From an older build, wait and retry once |
| `0x80000008`  | `FHSM_RV_RNG_FAILURE`           | **Critical** : DRBG failed self-test ; restart the process     |
| `0x80000009`  | `FHSM_RV_PROVIDER_UNAVAILABLE`  | from `C_Initialize` only : a required OpenSSL provider would not load. The module prints the reason and OpenSSL's error stack on stderr. After an OpenSSL upgrade, see AGD_PRE 3.3.1 |

Critical errors latch the module ERROR state: a failed self-test, a DRBG health-test alarm, a failed pairwise consistency test, or an audit line that could not be written or made durable. From then on every call returns `CKR_FUNCTION_FAILED` (`0x6`), except `C_Finalize` and the status queries (`C_GetInfo`, `C_GetSlotList`, `C_GetSlotInfo`, `C_GetTokenInfo`, `C_GetMechanismList`, `C_GetMechanismInfo`), and an operation already started does not complete. The only recovery is to restart the process (per FIPS 140-3 §7.10.5). The operator MUST also examine the audit log to determine the root cause before relaunching: the `state_transition` line to `ERROR` carries the reason, unless the audit write was itself the failure, in which case look at the storage first.

## 7. Routine maintenance

| Frequency | Task                                                                 |
|-----------|----------------------------------------------------------------------|
| Daily     | Confirm `freehsm-bound-service` is healthy ; check syslog for FHSM warnings |
| Weekly    | Verify each slot's audit chain ; archive log if it exceeds rotation threshold |
| Monthly   | Rotate User PINs as per site policy ; review audit aggregates for anomalies |
| Quarterly | Test `make repro` against a fresh checkout ; confirm digest still matches deployed binary |
| Yearly    | Re-run penetration-testing tooling ; update OE.OS / OE.OPENSSL pins if needed (triggers re-evaluation per ALC_CMC.md §8) |

## 7bis. Runtime modes

Two settings decide what the module does, and they are not the same thing:

* the **build profile** decides which mechanisms exist. `PROFILE=nist-approved-only` compiles the approved set only; `PROFILE=all-mechanisms` compiles all of them. `make show-profile` names it;
* the **runtime mode** decides how strictly an existing mechanism is used. It is read from the `FHSM_MODE` environment variable first, then from `mode =` in `/etc/freehsm/freehsm.conf`, and cached at the first lookup, so changing it after `C_Initialize` has no effect.

| Mode | Activation | Behaviour |
|---|---|---|
| `permissive` (default) | nothing, or `FHSM_MODE=permissive` | The profile's rules alone. |
| `strict` | `FHSM_MODE=strict` or `mode = strict` in the conf | Tightens what an `all-mechanisms` build accepts: approved minimum key sizes (RSA and DH 2048 bits), private keys always private and sensitive, a private key's value never read in clear. A `nist-approved-only` build applies the key-size minimums whatever the mode; the private-key rules follow the mode alone, so set `strict` there too. |

Strict mode also refuses the mechanisms NIST has not approved, as the `nist-approved-only` build does: `C_GetMechanismList` does not list them and a call naming one answers `CKR_MECHANISM_INVALID`. Until 2.11.0 strict mode listed them all, and an `all-mechanisms` build in strict mode still ran many of them (SHA-1 and MD5 digests, 3DES, RSA PKCS #1 v1.5 encryption, SHA-1 signatures among others): about twenty checks read the build profile alone. The former spellings `fips` (= `strict`) and `legacy` / `default` (= `permissive`) are still accepted, with a warning naming the replacement.

For FIPS 140-3 evaluation runs the operator MUST use a `PROFILE=nist-approved-only` build **and** set `FHSM_MODE=strict` (or `mode = strict` in the conf) before any `C_Initialize` (AGD_PRE, the checklist's item 6).

### Hardware-backed sealing (opt-in)

| Variable | Effect |
|---|---|
| `FHSM_TPM_SEALING=1` | At token init, the DEK is sealed to the host TPM 2.0 (PCRs 0-7). A companion `{slot}.tok.tpm` file is written next to the token. At login, the PBKDF2-unwrapped DEK is compared to the TPM-unsealed DEK. A mismatch, or an unseal that fails, refuses the login with `CKR_DEVICE_ERROR` — **read the note below before enabling this**. |
| `FHSM_INTEGRITY_ALLOW_UNSIGNED=1` | **DEV-ONLY** : bypasses every integrity-failure path (see §8 below) — this variable IS FORBIDDEN in production. |

#### Before enabling: the module's process needs TPM access

`FHSM_TPM_SEALING=1` makes the module shell out to `tpm2`, which opens
`/dev/tpmrm0`. On Debian and Ubuntu that node is `crw-rw---- root tss`, so the
account running the PKCS#11 application must be in the `tss` group:

```
id -Gn | tr ' ' '\n' | grep -qx tss || sudo usermod -aG tss "$(id -un)"
```

Group membership is established at login, so an existing session will not pick
it up; `newgrp tss` gives the current shell the new group without logging out.

Do not work around this by running the application as root. The token files
would be created root-owned and the service would then need root for every
subsequent operation, which is a larger concession than the one being avoided.

Without the group, every TPM call fails with a TCTI permission error and the
module reports `CKR_DEVICE_ERROR` with `tpm-unseal-failed` in the audit log --
the same signal as moved PCRs, so check the group before suspecting the PCRs.

#### Before enabling: the TPM must have a persistent primary key

Sealing binds to a persistent primary key at handle `0x81010001`. **The module
does not create it**, and if it is missing every seal fails. Nothing said so
until the sealing path was first exercised against real hardware; this is that
omission being corrected.

```
tpm2 readpublic -c 0x81010001            # present?  if not:
tpm2 createprimary -C o -g sha256 -G ecc -c /tmp/primary.ctx
tpm2 evictcontrol  -C o -c /tmp/primary.ctx 0x81010001
```

The handle is compile-time (`TPM_PARENT_HANDLE` in `src/fhsm_tpm.c`). An
operator whose TPM already uses `0x81010001` for something else currently has no
way to say so — that belongs in `freehsm.conf` and is not there yet.

`scripts/validate_tpm_sealing.sh` checks for the handle and offers to provision
it, and exercises the whole sealing lifecycle against a real TPM including the
PCR-change scenario below. Run it before trusting `FHSM_TPM_SEALING` with
anything.

#### What a PCR change means for you (#109)

Sealing binds the DEK to PCRs 0 through 7. Those registers measure firmware and
early boot: a BIOS/UEFI update, a Secure Boot key rotation, a bootloader or
kernel change will move at least one of them. When that happens the TPM refuses
to release the sealed DEK, and **every login on that token fails until you act**,
even with the correct PIN.

This is the intended behaviour of measured boot, not a fault. What you get back
is `CKR_DEVICE_ERROR`, deliberately distinct from `CKR_PIN_INCORRECT`:

| Return | Meaning | What to do |
|---|---|---|
| `CKR_PIN_INCORRECT` / `CKR_PIN_LOCKED` | The PIN was wrong. | Normal PIN handling. |
| `CKR_DEVICE_ERROR` | The PIN was right; the TPM side failed. | See below. |

Three causes produce `CKR_DEVICE_ERROR`, and the audit log distinguishes them:

* `tpm-unseal-failed` — the TPM could not release the key. Almost always moved
  PCRs after a firmware or kernel update; also seen when the TPM is absent or
  the resource manager is not running.
* `tpm-dek-mismatch` — the TPM released a key, but it is not the key the token
  store holds. The two are supposed to be the same. **Treat this as a possible
  substituted token file or sealed blob and investigate before proceeding.**
* `tpm-required-but-missing` — `FHSM_TPM_SEALING=1` but this token has no
  `.tpm` companion. It was created without sealing.

**Recovery from a firmware update.** The DEK is still recoverable from the token
file with the PIN — sealing is a second factor, not the only copy. Take a backup
of `{slot}.tok` and `{slot}.tok.tpm`, then either roll the firmware change back
so the PCRs return to their sealed values, or re-seal the token under the new
measurements. Losing the `.tpm` file alone does not lose the token; losing the
token file does.

**A failed unseal does not consume a PIN attempt.** Before v1.7.0 it did, and
the throttle escalated with it, so a routine firmware update locked the token
permanently for an operator who had done nothing wrong. That was a denial of
service and it is fixed. A genuinely wrong PIN still counts, throttles and
locks exactly as documented in §4.1.

**Take a backup before enabling `FHSM_TPM_SEALING` on a token that matters.**

### Hardened DRBG

The `fhsm_rng_bytes` API now routes through `fhsm_drbg_bytes` which adds (a) multi-source entropy seeding, (b) SP 800-90B health tests (RCT, APT, CRNGT), (c) auto-reseed every 1 MiB of output or every hour. Any health-test alarm latches the module to `FHSM_STATE_ERROR` and forces a service restart. See [`RNG.md`](RNG.md).

### Pair-wise consistency check

Every `C_GenerateKeyPair` is followed by a pairwise consistency test with the freshly generated key before anything is stored: an encrypt-decrypt round-trip for RSA, sign-verify for EC, EdDSA, ML-DSA and SLH-DSA, encapsulate-decapsulate for ML-KEM, and a recomputation of the public key for X25519/X448 and DH. Failure latches ERROR and the key is not stored. Cost : ~5 ms for RSA-2048, sub-ms for EC, ~50 ms for SLH-DSA-128s.

## 8. Forbidden actions

The following actions **invalidate** the certified configuration and **forfeit** the FIPS / CC certificate :

- Running a deployment that claims FIPS 140-3 conformance in `permissive` mode (`mode = permissive`, `FHSM_MODE` unset with no `mode =`, or the old spelling `legacy`), or with a module not built with `PROFILE=nist-approved-only`.
- Setting `FHSM_INTEGRITY_ALLOW_UNSIGNED=1` in any production context.
- Replacing `libfreehsm.so` with any other binary, even patched.
- Modifying any file in `/opt/freehsm/etc/`.
- Loading an OpenSSL provider other than the validated FIPS provider.
- Disabling `mlock` capability on the host.
- Disabling audit: `FHSM_AUDIT=off`, or a build with `-DFHSM_AUDIT_MANDATORY=0` (§4.2b), or an audit log on `/dev/null`, a FIFO or `tmpfs`.
- Operating the host without controlled physical access (violates OE.PHYS).

A site that performs any of the above is operating *outside* the certified TOE and may not advertise FIPS 140-3 / CC EAL4+ compliance.
