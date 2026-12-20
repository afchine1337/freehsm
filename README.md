# FreeHSM --- FIPS 140-3 / CC EAL4+ discipline, without the certificate

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![REUSE status](https://api.reuse.software/badge/github.com/afchine1337/freehsm)](https://api.reuse.software/info/github.com/afchine1337/freehsm)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13190/badge)](https://www.bestpractices.dev/projects/13190)
[![CI](https://github.com/afchine1337/freehsm/actions/workflows/ci.yml/badge.svg)](https://github.com/afchine1337/freehsm/actions/workflows/ci.yml)
[![Wycheproof](https://github.com/afchine1337/freehsm/actions/workflows/wycheproof.yml/badge.svg)](https://github.com/afchine1337/freehsm/actions/workflows/wycheproof.yml)
[![Fuzz](https://github.com/afchine1337/freehsm/actions/workflows/fuzz.yml/badge.svg)](https://github.com/afchine1337/freehsm/actions/workflows/fuzz.yml)
[![Reproducible build](https://github.com/afchine1337/freehsm/actions/workflows/dist-verify.yml/badge.svg)](https://github.com/afchine1337/freehsm/actions/workflows/dist-verify.yml)
[![Mirror](https://github.com/afchine1337/freehsm/actions/workflows/mirror.yml/badge.svg)](https://github.com/afchine1337/freehsm/actions/workflows/mirror.yml)

> French version: see [`README.fr.md`](README.fr.md). Documentation index: [`docs/DOC_INDEX.md`](docs/DOC_INDEX.md).
>
> **FreeHSM** is an open-source PKCS#11 library, stewarded by **[Simorgh Labs](https://chaharsou.com)**, with command-line tools built on it for tokens, certificate requests, a small CA, signing and encryption, a desktop interface and a signing service (see *Tools* below). *(Repository renamed from `freehsm-c` to `freehsm` in July 2026; old URLs redirect.)*
>
> **Uncertified.** A CMVP or CC certificate costs more than this project will ever have, and that cost is precisely the barrier that keeps public bodies, universities, teaching institutions and developing countries away from auditable cryptography. The ten evaluation documents are published as worked examples — material that is hard to find outside a paid engagement. What a certificate attests, discipline can make checkable: by anyone, for free.
>
> This is software given away. It is not sold, it is not positioned against anyone's product, and it makes no claim to be first at anything.

Native **C11** implementation of a PKCS#11 v3.2 software HSM, written to the FIPS 140-3 Level 1 and Common Criteria EAL4+ (ALC_FLR.2 + AVA_VAN.5) methodologies — not to obtain either certificate.

## Why C ?

FreeHSM began as a Python proof of concept, which could not be evaluated:

- The interpreter is inside the module boundary, which becomes unmanageable.
- The Python allocator is garbage-collected --- no zeroization guarantee.
- The crypto primitives delegate to `cryptography` (CFFI → libssl), adding an untraceable boundary.

The C module removes these obstacles: a single `.so` (`libfreehsm.so`) that loads the **OpenSSL FIPS provider** (3.x or 4.x, validated separately by the OpenSSL project), keeps every SSP in an `mlock()`-ed *secure heap*, and whose boundary is the `C_*` PKCS#11 symbols alone.

## Structure

```
freehsm/
├── Makefile                 # Hardened build, tests, lint, reproducibility, generate
├── Dockerfile.build         # Pinned image for reproducible builds (Debian 13)
├── include/                 # Module headers; fhsm_pkcs11_mechanisms.h is [GENERATED]
├── src/
│   ├── fhsm_pkcs11.c        # C_* entry points (the TSFI)
│   ├── fhsm_token.c         # Token store, PIN throttle and lockout
│   ├── fhsm_audit.c         # Append-only, HMAC-chained audit log
│   ├── fhsm_crypto.c        # OpenSSL wrappers, provider loading, KAT runner
│   ├── fhsm_drbg.c          # DRBG with SP 800-90B health tests
│   ├── fhsm_pairwise.c      # Pairwise consistency tests at key-pair generation
│   ├── fhsm_integrity.c     # Boot self-test: .fhsm_digest section + SHA-256
│   ├── fhsm_state.c         # State machine (FIPS 140-3 §7.4.2)
│   ├── fhsm_memory.c        # Secure heap
│   ├── fhsm_tpm.c, ...      # Optional TPM 2.0 sealing
│   ├── gen/fhsm_dispatch.c  # [GENERATED] mechanism table and weak stubs
│   └── dispatch/            # Handlers per family
├── tools/                   # fhsm-token, fhsm-csr, fhsm-ca, fhsm-sign, fhsm-crypt,
│                            # fhsm-gui, freehsm-audit
├── service/                 # fhsm-service, the signing daemon
├── scripts/
│   ├── gen_p11_thunks.py    # Single source of truth for the mechanism table
│   ├── sign_module.sh       # Patches the SHA-256 digest into .fhsm_digest
│   └── ...                  # Reproducible build, release, FIPS and TPM validation
├── kat/                     # Boot self-test vectors, CAVP .rsp parser and samples
├── fuzz/                    # libFuzzer harnesses (nightly in CI)
├── tests/                   # Unit, integration and regression tests (make tests)
└── docs/                    # DOC_INDEX.md lists every document, in both languages
```

## Build

```bash
# Prerequisites: a C compiler, make, Python 3 and the OpenSSL development files
sudo apt install -y build-essential libssl-dev python3
# A signed module loads the OpenSSL FIPS provider: install it, or build it
# from the OpenSSL sources (./Configure enable-fips && make install_fips).
# docs/AGD_PRE.md has the whole installation.

make PROFILE=nist-approved-only            # library + tools, approved mechanisms only
make PROFILE=all-mechanisms                # library + tools, every mechanism
make PROFILE=nist-approved-only tests      # the whole test suite (pass PROFILE every time)
make PROFILE=nist-approved-only lint
make show-profile                          # which profile the generated sources are for
make integrity                             # patch the SHA-256 into the module
make gui                                   # fhsm-gui (needs GTK 4, docs/FHSM_GUI.md)
make repro                                 # build inside the pinned Docker image
make dist-verify                           # build twice, assert byte-identical SHA-256
make dist                                  # reproducible source tar.xz
```

`make` without `PROFILE=` regenerates for `nist-approved-only`, so pass the
profile on every call, `tests` included.

## Mechanisms

The mechanism table is not hand-written: it is generated from a **single
source of truth** (`scripts/gen_p11_thunks.py`), which lets an evaluator diff
one file against §4 of the Security Policy. The generated reference,
[`docs/MECHANISMS.md`](docs/MECHANISMS.md), lists every mechanism with its
approval status, handler and reference, and its header gives the counts: 262
mechanisms at the time of writing, 151 of them approved.

Two settings decide what a deployment offers:

- the **build profile**: `PROFILE=nist-approved-only` compiles the approved
  mechanisms only, and a call naming any other answers
  `CKR_MECHANISM_INVALID`; `PROFILE=all-mechanisms` compiles all of them;
- the **runtime mode** (`FHSM_MODE=strict` or `permissive`): it tightens how a
  compiled mechanism is used (key sizes, private keys) and, like the
  `nist-approved-only` build, neither lists nor runs the non-approved ones
  (`docs/AGD_OPE.md` §7bis).

The families covered include AES (GCM, CCM, CBC, CTR, XTS, key wrap, CMAC,
GMAC), SHA-2, SHA-3 and SHAKE, HMAC, RSA (PSS, OAEP, PKCS #1 v1.5), ECDSA and
ECDH, EdDSA, X25519 and X448, ML-KEM, ML-DSA and HashML-DSA, SLH-DSA and
HashSLH-DSA, HSS/LMS verification, a composite ML-DSA-65 + Ed25519 signature
(`all-mechanisms`), DSA and DH, HKDF, PBKDF2, SP 800-108 KDFs and the TLS and
IKE derivations. KMAC and the two early hybrid constructions were withdrawn
in 2026; `docs/AGD_OPE.md` §3 says why.

## Tools

Built from this repository on top of the library (`make install` installs the library and `freehsm-audit`; the other tools are run from `tools/` or packaged separately):

- `fhsm-token` — initialise a token and show its state (`docs/FHSM_TOKEN.md`);
- `fhsm-csr`, `fhsm-ca`, `fhsm-sign`, `fhsm-crypt` — certificate requests, a
  small CA, signatures, CMS encryption;
- `fhsm-gui` — a desktop interface, with an expert mode for developers of
  PKCS#11 modules (`docs/FHSM_GUI.md`);
- `freehsm-audit` — verifies the audit log's chain;
- `fhsm-service` — a signing daemon (`docs/DEPLOYING_THE_SERVICE.md`).

## Evaluation status

| Step                                          | Status | Evidence |
|-----------------------------------------------|--------|----------|
| Strict C11 source                             | ✅     | `Makefile` (`-std=c11 -Wpedantic -Werror`) |
| Single cryptographic boundary                 | ✅     | `docs/FIPS_140_3.md` §2 |
| mlock-ed secure heap for SSPs                 | ✅     | `src/fhsm_memory.c` |
| FIPS 140-3 §7.4.2 state machine, error state enforced | ✅ | `src/fhsm_state.c`, `tests/test_error_state.c` |
| Boot KAT (AES-GCM, SHA, HMAC, DRBG)           | ✅     | `kat/fhsm_kat_vectors.c` |
| **Boot integrity** (SHA-256 of .so)           | ✅     | `src/fhsm_integrity.c` + `scripts/sign_module.sh` |
| DRBG health tests (SP 800-90B)                | ✅     | `src/fhsm_drbg.c`, `docs/RNG.md` |
| HMAC-chained, durable audit log               | ✅     | `src/fhsm_audit.c`, `docs/AUDIT_DURABILITY.md` |
| Algorithms restricted to approved set         | ✅     | `PROFILE=nist-approved-only` build |
| Exponential PIN throttle + lockout            | ✅     | `src/fhsm_token.c` |
| Generated mechanism table and reference       | ✅     | `scripts/gen_p11_thunks.py`, `docs/MECHANISMS.md` |
| Non-proprietary Security Policy               | ✅     | `docs/FIPS_140_3.md` |
| CC EAL4+ Target of Evaluation                 | ✅     | `docs/EAL4_PLUS.md` |
| CAVP `.rsp` parser + sample vectors           | ✅     | `kat/fhsm_kat_rsp.c` + `kat/cavp/` (13 files) |
| Full CAVP set (100+/algo)                     | 🟡     | parser ready, vector sets not imported |
| Wycheproof vectors                            | ✅     | `wycheproof.yml` workflow |
| **Reproducible build** (pinned Dockerfile)    | ✅     | `Dockerfile.build` + `make dist-verify` |
| **Complete CC EAL4+ docs** (ATE/AVA/ALC/AGD)  | ✅     | 10 documents in `docs/` |
| Fuzzing                                       | ✅     | `fuzz/`, nightly `fuzz.yml` |
| Coverage measurement                          | ⏳     | not wired |
| Validated OpenSSL FIPS provider               | n/a    | deployment choice; the module runs against whichever provider the operator installs |
| Third-party code audit (CC lab)               | ⏳     | commercial step |
| CMVP / CC lab submission                      | n/a    | not planned — see the note on certification below |

Legend : ✅ implemented · 🟡 partial/scaffold · ⏳ to do · n/a out of scope

## Compatibility with the Python proof of concept

**The API is compatible; the token files are not.** An application that spoke
PKCS#11 to the Python proof of concept speaks to this module unchanged. The
token store is not: the proof of concept wrote JSON, this module writes the
fixed-field binary format described in `docs/TOKEN_STORE_FORMAT.md`, and a
`.tok` written by one does not open in the other. Migrate by re-importing the
objects, not by copying the files.

## Synthesis

- **Strict C11** hardened (`-Werror -Wpedantic -fstack-protector-strong ...`), single cryptographic boundary (`libfreehsm.so` + the OpenSSL FIPS provider).
- **261 mechanisms** in the generated table, 150 of them approved, from a single auditable source of truth; the build profile decides which are compiled in.
- **A result never leaves before its audit line is durable**, and a module in its error state refuses every operation and records why.
- **Boot self-test FIPS 140-3 §7.10.2** : `.fhsm_digest` ELF section patched post-build, SHA-256 of the .so (digest area zeroized) verified before the FIPS provider loads.
- **Reproducible build** : `Dockerfile.build` pinned by digest. `make dist-verify` builds twice and asserts identical SHA-256.
- **CAVP `.rsp` parser** with sample vectors; Wycheproof vectors in CI.
- **10 evaluation documents** covering what a full CC EAL4+ / FIPS 140-3 dossier contains (Security Policy, TOE, Architecture, Mechanisms, Reproducible Build, ATE_FUN, AVA_VAN, ALC_CMC, AGD_PRE, AGD_OPE) — written to the methodologies and published as worked examples, not submitted anywhere.
- **About 59 000 lines of C** in the library, tools and service, and 47 000 in about 180 test programs.
- **Certification.** FreeHSM holds no certificate. A CMVP or CC submission costs more than this project will ever have, and that cost is exactly the barrier that keeps public bodies, universities and developing countries away from auditable cryptography. The ten evaluation documents are published as worked examples of how such a module is specified and tested — material that is otherwise hard to find outside a paid engagement. What a certificate attests, discipline can make verifiable: by anyone, at no cost.

---

## Acknowledgements

Most of what has been fixed since v1.4.0 was found by people outside this
project, and several of those things could not have been found inside it. Who
found what, specifically: [`ACKNOWLEDGEMENTS.md`](ACKNOWLEDGEMENTS.md).

## Maintainer & brand

**Simorgh Labs — Open Source Cryptography and Digital Trust** — sponsoring entity for the FreeHSM project, which ships the PKCS#11 library together with `fhsm-token`, `fhsm-csr`, `fhsm-ca`, `fhsm-sign`, the `fhsm-gui` desktop interface and the `fhsm-service` daemon, including PQC composite signatures per IETF LAMPS. Maintained by Afchine Madjlessi (`afchine.mad@gmail.com`). All releases are GPG-signed with key `743A 6A59 04A1 461A 6464 08DE 4856 0162 DBBF 28A2` (Ed25519, unchanged across the rebrand). The PKCS#11 module reports `manufacturerID = "Simorgh Labs"` (truncated to the 32-octet field per PKCS#11 v3.2 §C.6.1). The library binary name `libfreehsm.so` and all PKCS#11 identifiers are stable — the rebrand changes no consumer-facing interface. Name and logo usage: see [`TRADEMARK.md`](TRADEMARK.md).
