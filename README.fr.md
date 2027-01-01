# FreeHSM --- la discipline FIPS 140-3 / CC EAL4+, sans le certificat

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![REUSE status](https://api.reuse.software/badge/github.com/afchine1337/freehsm)](https://api.reuse.software/info/github.com/afchine1337/freehsm)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13190/badge)](https://www.bestpractices.dev/projects/13190)
[![CI](https://github.com/afchine1337/freehsm/actions/workflows/ci.yml/badge.svg)](https://github.com/afchine1337/freehsm/actions/workflows/ci.yml)
[![Wycheproof](https://github.com/afchine1337/freehsm/actions/workflows/wycheproof.yml/badge.svg)](https://github.com/afchine1337/freehsm/actions/workflows/wycheproof.yml)
[![Fuzz](https://github.com/afchine1337/freehsm/actions/workflows/fuzz.yml/badge.svg)](https://github.com/afchine1337/freehsm/actions/workflows/fuzz.yml)
[![Reproducible build](https://github.com/afchine1337/freehsm/actions/workflows/dist-verify.yml/badge.svg)](https://github.com/afchine1337/freehsm/actions/workflows/dist-verify.yml)
[![Mirror](https://github.com/afchine1337/freehsm/actions/workflows/mirror.yml/badge.svg)](https://github.com/afchine1337/freehsm/actions/workflows/mirror.yml)


> Version anglaise : voir [`README.md`](README.md). Index documentation : [`docs/DOC_INDEX.md`](docs/DOC_INDEX.md).
> English version: see [`README.md`](README.md). Documentation index: [`docs/DOC_INDEX.md`](docs/DOC_INDEX.md).
>
> **FreeHSM** est une bibliothèque PKCS#11 open source, portée par **[Simorgh Labs](https://chaharsou.com)**, avec des outils en ligne de commande construits dessus pour les tokens, les demandes de certificat, une petite AC, la signature et le chiffrement, une interface de bureau et un service de signature (voir *Outils* plus bas). *(Dépôt renommé de `freehsm-c` en `freehsm` en juillet 2026 ; les anciennes URLs redirigent.)*
>
> **Non certifié.** Un certificat CMVP ou CC coûte plus que ce projet n'aura jamais, et ce coût est précisément la barrière qui écarte les organismes publics, les universités, les établissements d'enseignement et les pays en développement d'une cryptographie auditable. Les dix documents d'évaluation sont publiés comme exemples travaillés — une matière difficile à trouver hors d'une prestation payante. Ce qu'un certificat atteste, la discipline peut le rendre vérifiable : par quiconque, gratuitement.
>
> C'est un logiciel donné. Il n'est pas vendu, il n'est positionné contre le produit de personne, et il ne prétend être le premier en rien.

> **Note sur le badge OpenSSF/CII** : le projet est enregistré sur `bestpractices.dev` (ID 13190). `bestpractices.dev` (OpenSSF Best Practices) est le successeur officiel du programme CII Best Practices : un seul badge couvre les deux.

Implémentation native en **C11** d'un HSM logiciel PKCS#11 v3.2, écrite selon les méthodologies FIPS 140-3 Niveau 1 et Common Criteria EAL4+ (ALC_FLR.2 + AVA_VAN.5) — pas pour obtenir l'un ou l'autre certificat.

## Pourquoi C ?

FreeHSM a commencé comme preuve de concept en Python, qui ne pouvait pas être évaluée :

- L'interpréteur fait partie du périmètre du module, qui devient ingérable.
- L'allocateur Python est garbage-collecté --- aucune garantie de zéroisation.
- Les primitives crypto délèguent à `cryptography` (CFFI → libssl), ce qui rajoute une frontière impossible à tracer.

Le module C élimine ces obstacles : un seul `.so` (`libfreehsm.so`) qui charge le **provider FIPS d'OpenSSL** (3.x ou 4.x, validé séparément par le projet OpenSSL), garde tous les SSP dans un *secure heap* `mlock()`-é, et dont la frontière se compose des seuls symboles `C_*` PKCS#11.

## Structure

```
freehsm/
├── Makefile                 # Build durci, tests, lint, reproductibilité, generate
├── Dockerfile.build         # Image pinnée pour le build reproductible (Debian 13)
├── include/                 # En-têtes du module ; fhsm_pkcs11_mechanisms.h est [GÉNÉRÉ]
├── src/
│   ├── fhsm_pkcs11.c        # Points d'entrée C_* (la TSFI)
│   ├── fhsm_token.c         # Stockage du token, throttle et verrouillage du PIN
│   ├── fhsm_audit.c         # Journal d'audit append-only, chaîné par HMAC
│   ├── fhsm_crypto.c        # Wrappers OpenSSL, chargement du provider, KAT
│   ├── fhsm_drbg.c          # DRBG avec tests de santé SP 800-90B
│   ├── fhsm_pairwise.c      # Tests de cohérence par paire à la génération de bi-clés
│   ├── fhsm_integrity.c     # Self-test au boot : section .fhsm_digest + SHA-256
│   ├── fhsm_state.c         # State machine (FIPS 140-3 §7.4.2)
│   ├── fhsm_memory.c        # Secure heap
│   ├── fhsm_tpm.c, ...      # Scellement TPM 2.0 optionnel
│   ├── gen/fhsm_dispatch.c  # [GÉNÉRÉ] table des mécanismes et stubs faibles
│   └── dispatch/            # Handlers par famille
├── tools/                   # fhsm-token, fhsm-csr, fhsm-ca, fhsm-sign, fhsm-crypt,
│                            # fhsm-gui, freehsm-audit
├── service/                 # fhsm-service, le démon de signature
├── scripts/
│   ├── gen_p11_thunks.py    # Source unique de vérité de la table des mécanismes
│   ├── sign_module.sh       # Patche le digest SHA-256 dans .fhsm_digest
│   └── ...                  # Build reproductible, release, validation FIPS et TPM
├── kat/                     # Vecteurs du self-test, parseur CAVP .rsp et échantillons
├── fuzz/                    # Harnais libFuzzer (chaque nuit en CI)
├── tests/                   # Tests unitaires, d'intégration et de régression (make tests)
└── docs/                    # DOC_INDEX.md liste chaque document, dans les deux langues
```

## Build

```bash
# Pré-requis : un compilateur C, make, Python 3 et les fichiers de développement d'OpenSSL
sudo apt install -y build-essential libssl-dev python3
# Un module signé charge le provider FIPS d'OpenSSL : l'installer, ou le
# compiler depuis les sources d'OpenSSL (./Configure enable-fips && make install_fips).
# docs/AGD_PRE.md donne l'installation complète.

make PROFILE=nist-approved-only            # bibliothèque + outils, mécanismes approuvés seuls
make PROFILE=all-mechanisms                # bibliothèque + outils, tous les mécanismes
make PROFILE=nist-approved-only tests      # toute la suite de tests (passer PROFILE à chaque fois)
make PROFILE=nist-approved-only lint
make show-profile                          # pour quel profil les sources générées le sont
make integrity                             # patche le SHA-256 dans le module
make gui                                   # fhsm-gui (GTK 4 requis, docs/FHSM_GUI.md)
make repro                                 # build dans l'image Docker pinnée
make dist-verify                           # build deux fois, vérifie des SHA-256 identiques
make dist                                  # tar.xz source reproductible
```

`make` sans `PROFILE=` régénère pour `nist-approved-only` : passer le profil à
chaque appel, `tests` compris.

## Mécanismes

La table des mécanismes n'est pas écrite à la main : elle est générée à partir
d'une **source unique de vérité** (`scripts/gen_p11_thunks.py`), ce qui permet
à un évaluateur de comparer un seul fichier à la §4 de la Security Policy. La
référence générée, [`docs/MECHANISMS.md`](docs/MECHANISMS.md), liste chaque
mécanisme avec son statut d'approbation, son handler et sa référence, et son
en-tête donne les décomptes : 264 mécanismes au moment où ces lignes sont
écrites, dont 153 approuvés.

Deux réglages décident de ce qu'offre un déploiement :

- le **profil de construction** : `PROFILE=nist-approved-only` ne compile que
  les mécanismes approuvés, et un appel qui en nomme un autre répond
  `CKR_MECHANISM_INVALID` ; `PROFILE=all-mechanisms` les compile tous ;
- le **mode d'exécution** (`FHSM_MODE=strict` ou `permissive`) : il resserre
  l'usage d'un mécanisme compilé (tailles de clé, clés privées) et, comme la
  construction `nist-approved-only`, ne liste ni n'exécute les non approuvés
  (`docs/AGD_OPE.md` §7bis).

Les familles couvertes comprennent AES (GCM, CCM, CBC, CTR, XTS, key wrap,
CMAC, GMAC), SHA-2, SHA-3 et SHAKE, HMAC, KMAC, RSA (PSS, OAEP, PKCS #1 v1.5), ECDSA
et ECDH, EdDSA, X25519 et X448, ML-KEM, ML-DSA et HashML-DSA, SLH-DSA et
HashSLH-DSA, la vérification HSS/LMS, une signature composite ML-DSA-65 + Ed25519
(`all-mechanisms`), DSA et DH, HKDF, PBKDF2, les KDF SP 800-108 et les
dérivations TLS et IKE. Les deux premières constructions hybrides ont été
retirées en 2026 ; `docs/AGD_OPE.md` §3 dit pourquoi.

## Outils

Construits dans ce dépôt au-dessus de la bibliothèque (`make install` installe la bibliothèque et `freehsm-audit` ; les autres outils se lancent depuis `tools/` ou sont empaquetés à part) :

- `fhsm-token` — initialise un token et affiche son état (`docs/FHSM_TOKEN.md`) ;
- `fhsm-csr`, `fhsm-ca`, `fhsm-sign`, `fhsm-crypt` — demandes de certificat,
  petite AC, signatures, chiffrement CMS ;
- `fhsm-gui` — une interface de bureau, avec un mode expert pour qui développe
  des modules PKCS#11 (`docs/FHSM_GUI.md`) ;
- `freehsm-audit` — vérifie la chaîne du journal d'audit ;
- `fhsm-service` — un démon de signature (`docs/DEPLOYING_THE_SERVICE.md`).

## Statut d'évaluation

| Étape                                       | Statut | Évidence                                |
|---------------------------------------------|--------|-----------------------------------------|
| Code source en C11 strict                   | ✅     | `Makefile` (`-std=c11 -Wpedantic -Werror`) |
| Frontière cryptographique unique            | ✅     | `docs/FIPS_140_3.md` §2                 |
| Secure heap mlock-é pour SSP                | ✅     | `src/fhsm_memory.c`                     |
| State machine FIPS 140-3 §7.4.2, état d'erreur appliqué | ✅ | `src/fhsm_state.c`, `tests/test_error_state.c` |
| KAT au démarrage (AES-GCM, SHA, HMAC, DRBG) | ✅     | `kat/fhsm_kat_vectors.c`                |
| **Intégrité au démarrage** (SHA-256 .so)    | ✅     | `src/fhsm_integrity.c` + `scripts/sign_module.sh` |
| Tests de santé du DRBG (SP 800-90B)         | ✅     | `src/fhsm_drbg.c`, `docs/RNG.md`        |
| Journal d'audit chaîné par HMAC et durable  | ✅     | `src/fhsm_audit.c`, `docs/AUDIT_DURABILITY.md` |
| Algorithmes restreints au set approuvé      | ✅     | construction `PROFILE=nist-approved-only` |
| Throttle exponentiel + lockout PIN          | ✅     | `src/fhsm_token.c`                      |
| Table et référence des mécanismes générées  | ✅     | `scripts/gen_p11_thunks.py`, `docs/MECHANISMS.md` |
| Security Policy non-propriétaire            | ✅     | `docs/FIPS_140_3.md`                    |
| Target of Evaluation CC EAL4+               | ✅     | `docs/EAL4_PLUS.md`                     |
| Parseur CAVP `.rsp` + vecteurs d'exemple    | ✅     | `kat/fhsm_kat_rsp.c` + `kat/cavp/` (13 fichiers) |
| Jeu CAVP complet (100+/algo)                | 🟡     | parseur prêt, jeux de vecteurs non importés |
| Vecteurs Wycheproof                         | ✅     | workflow `wycheproof.yml`               |
| **Build reproductible** (Dockerfile pinné)  | ✅     | `Dockerfile.build` + `make dist-verify` |
| **Docs CC EAL4+ complètes** (ATE/AVA/ALC/AGD)| ✅    | 10 documents dans `docs/`               |
| Fuzzing                                     | ✅     | `fuzz/`, `fuzz.yml` chaque nuit         |
| Mesure de couverture                        | ⏳     | pas branchée                            |
| Provider OpenSSL FIPS validé                | n/a    | choix de déploiement : le module tourne contre le provider que l'exploitant installe |
| Audit code par tiers (lab CC)               | ⏳     | étape payante                            |
| Soumission CMVP / labo CC                   | n/a    | non prévue — voir la note sur la certification plus bas |

Légende : ✅ implémenté · 🟡 partiel/scaffold · ⏳ à faire · n/a hors périmètre

## Compatibilité avec le POC Python

**L'API est compatible ; les fichiers de token ne le sont pas.** Une
application PKCS#11 qui parlait au POC Python parle à ce module sans
changement. Le stockage du token, non : le POC écrivait du JSON, ce module
écrit le format binaire à champs fixes décrit dans
`docs/TOKEN_STORE_FORMAT.md`, et un `.tok` écrit par l'un ne s'ouvre pas dans
l'autre. La migration se fait en réimportant les objets, pas en copiant les
fichiers.

## Synthèse

- **C11 strict** durci (`-Werror -Wpedantic -fstack-protector-strong …`), frontière cryptographique unique (`libfreehsm.so` + le provider FIPS d'OpenSSL).
- **264 mécanismes** dans la table générée, dont 153 approuvés, depuis une source unique de vérité auditable ; le profil de construction décide lesquels sont compilés.
- **Aucun résultat ne sort avant que sa ligne d'audit soit durable**, et un module dans son état d'erreur refuse toute opération et enregistre pourquoi.
- **Boot self-test FIPS 140-3 §7.10.2** : section ELF `.fhsm_digest` patchée après le build, SHA-256 du `.so` (zone du digest mise à zéro) vérifié avant le chargement du provider FIPS.
- **Build reproductible** : `Dockerfile.build` pinné par digest. `make dist-verify` construit deux fois et vérifie des SHA-256 identiques.
- **Parseur CAVP `.rsp`** avec des vecteurs d'exemple ; vecteurs Wycheproof en CI.
- **10 documents d'évaluation** couvrant ce que contient un dossier CC EAL4+ / FIPS 140-3 complet (Security Policy, TOE, Architecture, Mécanismes, Build reproductible, ATE_FUN, AVA_VAN, ALC_CMC, AGD_PRE, AGD_OPE) — écrits selon les méthodologies et publiés comme exemples travaillés, soumis nulle part.
- **Environ 59 000 lignes de C** dans la bibliothèque, les outils et le service, et 47 000 dans environ 180 programmes de test.
- **Certification.** FreeHSM ne détient aucun certificat. Une soumission CMVP ou CC coûte plus que ce projet n'aura jamais, et ce coût est exactement la barrière qui écarte les organismes publics, les universités et les pays en développement d'une cryptographie auditable. Les dix documents d'évaluation sont publiés comme exemples travaillés de la façon dont un tel module est spécifié et testé — une matière difficile à trouver hors d'une prestation payante. Ce qu'un certificat atteste, la discipline peut le rendre vérifiable : par quiconque, gratuitement.

---

## Remerciements

La plupart de ce qui a été corrigé depuis la v1.4.0 a été trouvé par des
personnes extérieures au projet, et plusieurs de ces choses n'auraient pas pu
être trouvées de l'intérieur. Qui a trouvé quoi, précisément :
[`ACKNOWLEDGEMENTS.md`](ACKNOWLEDGEMENTS.md).

## Mainteneur et marque

**Simorgh Labs — Cryptographie open source et confiance numérique** — entité qui porte le projet FreeHSM, qui livre la bibliothèque PKCS#11 avec `fhsm-token`, `fhsm-csr`, `fhsm-ca`, `fhsm-sign`, l'interface de bureau `fhsm-gui` et le démon `fhsm-service`, y compris des signatures composites PQC selon IETF LAMPS. Maintenu par Afchine Madjlessi (`afchine.mad@gmail.com`). Toutes les versions sont signées GPG avec la clé `743A 6A59 04A1 461A 6464 08DE 4856 0162 DBBF 28A2` (Ed25519, inchangée lors du changement de marque). Le module PKCS#11 renvoie `manufacturerID = "Simorgh Labs"` (tronqué au champ de 32 octets selon PKCS#11 v3.2 §C.6.1). Le nom de la bibliothèque `libfreehsm.so` et tous les identifiants PKCS#11 sont stables — le changement de marque ne modifie aucune interface vue par les utilisateurs. Usage du nom et du logo : voir [`TRADEMARK.md`](TRADEMARK.md).
