# FreeHSM C — Architecture et décomposition modulaire

> English version: [`ARCHITECTURE.md`](ARCHITECTURE.md). In case of discrepancy, the English version prevails.

## 1. Objectifs

Ce document décrit l'architecture interne de la réimplémentation C de FreeHSM. L'objectif principal est de rendre la frontière cryptographique auditable en isolation, ce qui est requis à la fois par FIPS 140-3 (frontière unique, interfaces bien définies) et par CC EAL4+ (ADV_TDS.3 conception modulaire de base, ADV_FSP.4 spécification fonctionnelle complète).

Il a été relu contre le code le 2026-12-17. Là où le code et une version antérieure de ce texte divergeaient, le code a fait foi, et les sections ci-dessous disent ce qui a changé.

Le POC Python reste l'**implémentation de référence** pour la conformité comportementale au niveau de l'**API** : la suite C rejoue les mêmes traces PKCS#11. Ce n'est **pas** une référence de format sur disque — le POC utilisait du JSON, ce module utilise un store binaire à champs fixes, et un `.tok` du POC ne s'ouvre pas ici. `docs/TOKEN_STORE_FORMAT.md` fait foi, et le disait déjà pendant que cette ligne revendiquait une identité octet pour octet garantie par un `tests/test_token_interop.c` qui n'a jamais existé.

## 2. Gâteau en couches

```
                          ┌──────────────────────────┐
   ABI / TSFI ───────────►│  ABI PKCS#11 C_*         │
                          │  fhsm_pkcs11.c           │
                          │  (verrou d'entrée)       │
                          └────────────┬─────────────┘
                                       │ code par mécanisme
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
        │  Transverse : machine d'états, mémoire sécurisée, audit     │
        │   fhsm_state, fhsm_memory, fhsm_audit                       │
        └─────────────────────────────────────────────────────────────┘
                                       │
                                       ▼
                     ┌───────────────────────────────────────┐
                     │ OpenSSL 3.5 ou plus récent (4.x       │
                     │ compris), dans le contexte de         │
                     │ bibliothèque propre au module : le    │
                     │ fournisseur FIPS dans un build signé, │
                     │ le fournisseur default sinon          │
                     └───────────────────────────────────────┘
```

Les flèches sont à sens unique : les couches hautes dépendent des basses, jamais l'inverse. Les éléments transverses (état, mémoire, audit) sont liés à chaque unité de traduction et n'ont pas d'état propre à un appelant.

Tout appel OpenSSL du module avec un contexte de bibliothèque NULL va vers un `OSSL_LIB_CTX` privé, que le verrou d'entrée rend contexte par défaut du thread appelant le temps de chaque appel `C_*` (`include/fhsm_apilock.h`). La configuration OpenSSL de l'application — ses fournisseurs, y compris pkcs11-provider pointé vers ce module — ne sert donc jamais les opérations du module.

## 3. Responsabilités par sous-système

| Module | Responsabilité | TSFI |
|---|---|---|
| `fhsm_pkcs11.c` | Points d'entrée `C_*` : valider les arguments, vérifier le mécanisme, exécuter l'opération, émettre l'événement d'audit | **TSFI** |
| `fhsm_apilock.c` | Verrou d'entrée global, contexte de bibliothèque OpenSSL privé, libération différée des valeurs qu'un appel en cours peut encore lire | interne |
| `fhsm_state.c` | Machine d'états du module (FIPS 140-3 §7.4.2). Verrou pthread | interne |
| `fhsm_memory.c` | Tas sécurisé, `fhsm_zeroize`, `fhsm_ct_memcmp` | interne |
| `fhsm_crypto.c` | Enveloppes EVP, exécution des KAT, chargement des fournisseurs | interne |
| `fhsm_drbg.c` | Façade testée du DRBG d'OpenSSL (`docs/RNG.md`) | interne |
| `fhsm_audit.c` | Journal en ajout seul, chaîné par HMAC | interne |
| `fhsm_token.c` | Fichier de token binaire à champs fixes (`docs/TOKEN_STORE_FORMAT.md`), dérivation des PIN, chiffrement de la DEK, store d'objets, temporisation, verrouillage | interne |
| `fhsm_token_tpm.c`, `fhsm_tpm.c` | Scellement optionnel de la DEK par TPM 2.0 (§11.3) | interne |
| `fhsm_session.c` | Table de sessions bornée (128), rattachement slot↔token, suivi des rôles | interne |
| `fhsm_integrity.c` | Auto-test d'intégrité au démarrage (FIPS 140-3 §7.10.2) | interne |
| `fhsm_pairwise.c` | Test de cohérence par paire après génération d'une paire de clés (§11.2) | interne |
| `fhsm_mode.c`, `fhsm_conf.c` | Mode d'exécution, strict ou permissif (§11.4), et le fichier de configuration qu'il lit | interne |
| `fhsm_composite.c` | Signatures composites ML-DSA | interne |
| `fhsm_create_attrs.c`, `fhsm_pq_params.c`, `fhsm_ecdsa_raw.c` | Analyse des gabarits de `C_CreateObject` et des paramètres ML-DSA/SLH-DSA ; conversion du format des signatures ECDSA | interne |
| `src/gen/fhsm_dispatch.c`, `src/dispatch/*.c` | La table de mécanismes générée et les handlers de référence qu'elle désigne (§4) | interne |
| `kat/fhsm_kat_vectors.c`, `kat/cavp_extended.c` | Vecteurs de test à réponse connue et leur exécution | interne |

`src/fhsm_revocation.c` (base de révocation et corps du répondeur OCSP) appartient à l'outil `fhsm-ca`, pas à la bibliothèque.

La bibliothèque est compilée avec `-fvisibility=hidden`. Elle exporte l'API PKCS#11 de `fhsm_pkcs11.c`, plus `fhsm_kat_results()` de `fhsm_crypto.c`, que lit le banc de test ; tout le reste est caché.

## 4. Table des mécanismes

`scripts/gen_p11_thunks.py` est la liste unique des mécanismes que le module connaît, chacun avec son statut FIPS, sa famille, son opération et son handler. `make generate` en écrit trois fichiers, pour le profil de build donné :

- `include/fhsm_pkcs11_mechanisms.h` — constantes `CKM_*` et déclarations ;
- `src/gen/fhsm_dispatch.c` — `fhsm_mechanism_table[]`, triée, avec `fhsm_mechanism_lookup()` ;
- `docs/MECHANISMS.md` — la référence.

Dans le profil `nist-approved-only`, le handler de tout mécanisme non approuvé est `dispatch_reject_fips`.

**À quoi sert la table.** `C_GetMechanismList` et `C_GetMechanismInfo` en sont dérivés : un mécanisme est annoncé quand son handler est réel dans le profil actif et que le fournisseur chargé sait l'exécuter. Certains points d'entrée refusent aussi un mécanisme que la table n'annonce pas.

**Ce qu'elle n'est pas.** Ce n'est pas par elle que les opérations sont aiguillées. Rien dans le module n'appelle `fhsm_mechanism_table[].handler` : `C_EncryptInit`, `C_SignInit`, `C_DeriveKey` et les autres traitent les mécanismes à la main, et les fonctions `dispatch_*` de `src/dispatch/` sont des implémentations de référence. Une version antérieure de cette section montrait des entrées `{ CKM_..., FHSM_FIPS_APPROVED, &dispatch_... }` consultées par un aiguilleur avant chaque appel ; cet aiguilleur n'existe pas. Un mécanisme peut donc être annoncé et refusé par tous les points d'entrée ; `tests/test_advertised_operational` liste ceux qui le sont, et échoue sur tout autre.

## 5. Flux de données pour une opération typique (`C_Encrypt`, AES-GCM)

```
C_Encrypt(hSession, pData, ulDataLen, pEnc, pulEncLen)
       │
       │  1. Verrou d'entrée pris en PARTAGÉ ; le contexte de bibliothèque
       │     du module devient celui du thread
       │  2. Module initialisé et hors état d'erreur ? sinon refus
       │  3. Session valide, opération de chiffrement active ? sinon refus
       │  4. Demande de taille (pEnc == NULL) ou tampon trop petit : la
       │     taille est répondue
       ▼
code propre au mécanisme dans fhsm_pkcs11.c
       │
       │  5. Valeur de la clé lue dans le store (objet token ou session) ;
       │     une valeur sensible est dans le tas sécurisé
       │  6. IV : celui de l'appelant, ou 12 octets de fhsm_rng_bytes (un
       │     tirage raté met fin à l'appel)
       │  7. EVP_CIPHER_CTX : EncryptInit / Update / Final / GET_TAG, libéré
       ▼
opération terminée ; un événement d'audit « encrypt » (session, rôle, code retour)
       │
       ▼
verrou relâché, contexte de l'appelant rétabli ; retour
```

Un événement d'audit par appel, écrit une fois le résultat connu. Il ne contient ni données, ni clé, ni longueurs. (Une version antérieure de cette section décrivait quatre événements par appel — entrée, aiguillage, retour de la primitive, sortie ; le module ne les a jamais écrits.)

## 6. Build et reproductibilité

`scripts/build_reproducible.sh` construit la bibliothèque deux fois dans `Dockerfile.build` — Debian 13 (trixie), épinglée par empreinte d'image, avec l'OpenSSL de Debian — et compare les deux empreintes. `docs/REPRODUCIBLE_BUILD.md` décrit la procédure et ce qui est épinglé. `make dist` produit l'archive des sources, avec dates et propriétaires fixés.

Une version antérieure de cette section citait Debian 12, OpenSSL 3.2 et un numéro de certificat CMVP ; aucun n'était utilisé.

## 7. Threading

| Verrou | Portée | Tenu |
|---|---|---|
| `g_api_rw` (apilock.c) | Chaque appel `C_*`. PARTAGÉ pour la plupart ; EXCLUSIF pour `C_Initialize`, `C_Finalize`, `C_InitToken`, `C_DestroyObject`, `C_CloseSession`, `C_CloseAllSessions` | Tout l'appel |
| `g_state_mu` (state.c) | État du module | Microsecondes |
| `g_sess_mu` (session.c) | Table des sessions | Parcours de la table |
| `g_slots_mu` (pkcs11.c) | Table des slots | Recherche d'un slot |
| `t->mu` (par token) | Un token | Login, changement de PIN, modification du store, écriture du fichier — y compris le PBKDF2 et l'AES-GCM qu'ils demandent |
| `g_audit_mu` (audit.c) | Journal d'audit | Une écriture + fsync |
| `g_mtx` (drbg.c) | État des tests de santé | Un tirage |
| `g_mtx` (mode.c) | Lecture du mode | Une fois, puis en cache |

OpenSSL est appelé verrous tenus : le verrou d'entrée pendant tout l'appel, et le verrou d'un token autour de la dérivation et du chiffrement qui protègent sa DEK. C'est le verrou d'entrée, qui donne priorité aux écrivains, qui empêche une destruction de libérer une valeur qu'une autre session est en train de lire (`include/fhsm_apilock.h`). Une version antérieure de cette section affirmait qu'aucun verrou n'était tenu à travers la frontière OpenSSL ; c'était faux.

## 8. Chaîne de code-génération

```
scripts/gen_p11_thunks.py --profile=... (la liste des mécanismes)
        │
        ├──►  include/fhsm_pkcs11_mechanisms.h
        ├──►  src/gen/fhsm_dispatch.c
        └──►  docs/MECHANISMS.md
```

`make generate PROFILE=nist-approved-only` ou `PROFILE=all-mechanisms` (par défaut `nist-approved-only`). Le profil est fixé au build et inscrit dans la bibliothèque sous `fhsm_build_fips_strict`. Dans le build `nist-approved-only`, un mécanisme non approuvé n'est pas annoncé, et les points d'entrée qui consultent la table le refusent. Le mode d'exécution (§11.4) peut rendre strict un build `all-mechanisms` ; il ne peut pas rendre permissif un build `nist-approved-only`.

Il n'y a ni gabarit `include/fhsm_pkcs11.in.h` ni en-tête public généré : `fhsm_pkcs11.c` déclare lui-même son ABI.

## 9. Tests et couverture

| Suite | Pilote | Portée |
|---|---|---|
| KAT | `kat/fhsm_kat_vectors.c` | Toute primitive approuvée, à `C_Initialize` |
| Unitaires et API | `make PROFILE=... tests` | Les programmes `tests/test_*.c`, les deux profils en CI |
| Smoke | `tests/test_smoke.c` | Chiffrement/déchiffrement de bout en bout + altération |
| Dispatch | `tests/test_dispatch.c` | La table générée : ordre, handlers faibles/forts |
| Annoncé = opérationnel | `tests/test_advertised_operational` | Tout mécanisme annoncé est accepté par l'opération qu'il revendique, à quelques exceptions listées près |
| Audit | `tests/test_audit_verify.c` et voisins | Vérification de chaîne, rejet d'injection de ligne, contre-pression, commit groupé, multi-processus |
| Fuzzing | `fuzz/` (`make -f fuzz/Makefile.fuzz`) | Gabarits de `C_CreateObject`, paramètres ML-DSA/SLH-DSA, conversion des signatures ECDSA |
| ASan | `make asan` | Build de la suite avec AddressSanitizer |
| Externes | pkcs11-check, Wycheproof, `pkcs11-tool` d'OpenSC, suite de tests de pkcs11-provider | En CI ou à la main ; voir `docs/PKCS11_CHECK_CAMPAIGN.md` |
| Interop token | *(aucun)* | **Non construit.** Voir `docs/ATE_FUN.md` §Known gaps — l'interopérabilité octet pour octet avec le POC n'est pas un objectif : les formats de store diffèrent par conception |

Une version antérieure de ce tableau citait un fuzzer de l'analyseur de token, une cible `make coverage` avec des seuils de lignes et de branches, et une cible `make memcheck`. Aucune n'existe.

## 10. Migration depuis le POC Python

Il n'y a pas de chemin de migration des données stockées. Le POC stockait les tokens en JSON ; ce module stocke un fichier binaire à champs fixes, et aucun ne lit le format de l'autre. Ce qui se transpose, c'est l'API PKCS#11 et le comportement derrière : une application écrite pour le POC fonctionne avec ce module, sur des tokens provisionnés ici.

Une version antérieure de cette section décrivait un remplacement de la bibliothèque sur place, avec reprise de tous les slots, clés, compteurs de PIN et chaînes d'audit. Ce n'a jamais été vrai du format sur disque, et rien ne le testait.

## 11. Ajouts depuis la v1.1.0

### 11.1 DRBG testé (`src/fhsm_drbg.c`)

Voir `docs/RNG.md`, qui fait référence. En bref : `fhsm_rng_bytes` tire du DRBG d'OpenSSL via `fhsm_drbg_bytes`, qui applique à sa sortie les tests SP 800-90B RCT (seuil 6) et APT (W = 512, seuil 19) et un test continu sur 16 octets, et ajoute l'entrée de quatre sources (SHA-384, `RAND_add`, estimation d'entropie 0) tous les 1 Mio ou toutes les heures. Une alarme verrouille l'état d'erreur, et un tirage raté met fin à l'opération qui l'a demandé. Les paires de clés sont générées par OpenSSL et n'y passent pas.

Cycle de vie : `fhsm_drbg_init` est appelé par `fhsm_crypto_init` après le chargement des fournisseurs et avant l'exécution des KAT.

### 11.2 Test de cohérence par paire (`src/fhsm_pairwise.c`)

Appelé par `C_GenerateKeyPair` après la génération de la paire et avant tout stockage : aller-retour chiffrement-déchiffrement RSA, signature-vérification EC, encapsulation-décapsulation ML-KEM, signature-vérification ML-DSA/SLH-DSA. Le résultat est audité ; un échec met le module en état d'erreur et la clé n'est pas stockée.

### 11.3 Scellement TPM 2.0 (`src/fhsm_token_tpm.c` + `src/fhsm_tpm.c`)

Activé par `FHSM_TPM_SEALING=1`. Un fichier compagnon `{path}.tpm` se place à côté du fichier de token ; le format `.tok` ne change pas.

```
       fhsm_token_init                       fhsm_token_login (PIN correct)
              │                                       │
              ▼                                       ▼
     FHSM_TPM_SEALING=1 ?                     {path}.tpm existe ?
              │ oui                          oui │            │ non
              ▼                                  ▼            ▼
      fhsm_tpm_seal(DEK)            descellement, compar.   scellement exigé ?
              │                     échec / différent │          │ oui
              ▼                                     ▼            ▼
      écrire {path}.tpm                 CKR_DEVICE_ERROR   login refusé
```

`C_InitToken` sur un token scellé (`fhsm_token_reinit`) scelle aussi la nouvelle DEK : dans `{path}.tpm.new` avant de modifier le token, renommé en place une fois le fichier du token écrit, supprimé sinon ; un TPM qui ne peut pas sceller fait refuser la réinitialisation. Un token dont le compagnon existe reste scellé même si `FHSM_TPM_SEALING` n'est plus positionné. (Jusqu'à la 2.10.0, le compagnon gardait l'ancienne DEK, et tout login après une réinitialisation donnait `CKR_DEVICE_ERROR`.)

Un TPM qui ne peut pas desceller, ou une DEK scellée différente de celle du token, est une erreur matérielle, pas un mauvais PIN : elle ne compte pas contre le PIN. `src/fhsm_tpm.c` lance les outils en ligne de commande `tpm2` par fork et exec, plutôt que de lier libtss2, pour rester à l'abri des changements de l'API TSS.

### 11.4 Mode d'exécution (`src/fhsm_mode.c`)

`FHSM_MODE` dans l'environnement, sinon `mode =` dans `/etc/freehsm/freehsm.conf` : `strict` ou `permissive` (les anciennes graphies `fips`, `legacy`, `default` sont acceptées avec un avertissement). La réponse est mise en cache après la première lecture. Le mode strict resserre ce qu'accepte un build `all-mechanisms` — tailles de clé minimales, clés privées toujours privées et sensibles, valeur d'une clé privée jamais lue en clair. Le mode strict refuse aussi, à l'appel, la plupart des mécanismes non approuvés d'une construction `all-mechanisms` (`CKR_MECHANISM_INVALID`), bien que `C_GetMechanismList` les liste encore, et pas encore tous : les condensés MD5, SHA-1, RIPEMD-160 et BLAKE2b passent toujours. Seul le profil `nist-approved-only` les retire tous. Les règles de taille de clé s'écrivent `fhsm_build_fips_strict || fhsm_mode_is_fips()`, donc un build `nist-approved-only` les applique dans les deux modes ; les règles sur les clés privées ne testent que `fhsm_mode_is_fips()`, donc elles suivent le mode dans tout build.

### 11.5 Gâteau en couches mis à jour

```
┌────────────────────────────────────────────────┐
│ Façade PKCS#11 v3.2 (fhsm_pkcs11.c)            │
│ Verrou d'entrée + contexte (fhsm_apilock.c)    │
├────────────────────────────────────────────────┤
│ Test par paire (fhsm_pairwise.c)               │
│ Mode (fhsm_mode.c, fhsm_conf.c)                │
│ Table des mécanismes (gen) + code par méca.    │
├────────────────────────────────────────────────┤
│ Store de tokens (fhsm_token.c)                 │
│ Scellement TPM (fhsm_token_tpm.c)              │
├────────────────────────────────────────────────┤
│ Primitives crypto (fhsm_crypto.c)              │
│ DRBG testé (fhsm_drbg.c)                       │
│ Enveloppe CLI TPM (fhsm_tpm.c)                 │
├────────────────────────────────────────────────┤
│ Audit + intégrité + machine d'états            │
├────────────────────────────────────────────────┤
│ OpenSSL 3.5+ / 4.x : fournisseur FIPS/default  │
└────────────────────────────────────────────────┘
```
