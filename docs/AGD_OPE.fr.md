# FreeHSM C — Guide d'utilisation opérationnelle (CC EAL4+ AGD_OPE.1)

> **Non certifié.** FreeHSM est construit selon les
> exigences FIPS 140-3 niveau 1 et Critères Communs EAL4+, et documenté selon
> leurs méthodologies. Un
> certificat coûte plus que ce projet n'aura jamais, et ce coût est précisément
> la barrière qui écarte les organismes publics, les universités et les pays en
> développement d'une cryptographie auditable. Ce qu'un certificat atteste, la
> discipline peut le rendre vérifiable — par quiconque, gratuitement.
>
> Ce document est un livrable d'évaluation, rédigé comme la méthodologie
> l'exige, comme si un certificat existait. Lire « certifié » partout comme
> « la configuration selon laquelle ce module est construit ». Il est publié
> comme exemple travaillé, non dans le cadre d'une soumission.

**TOE :** FreeHSM Cryptographic Module (la version que vous avez construite ; `v1.0.0-FIPS`, dans les brouillons antérieurs, était un espace réservé et n'a jamais existé comme release)
**Audience :** opérateurs Security Officer (SO) et User d'une TOE installée
**Pré-requis :** la TOE a été installée et amenée à l'état opérationnel sécurisé per `AGD_PRE.fr.md`

---

## 1. Rôles et responsabilités

| Rôle          | Identifiant | Services autorisés                                                            |
|---------------|-------------|-------------------------------------------------------------------------------|
| Security Officer (CO) | `CKU_SO`    | `C_InitToken`, `C_InitPIN`, `C_SetPIN` (propre), revue d'audit          |
| User                  | `CKU_USER`  | `C_GenerateKey`, `C_GenerateKeyPair`, `C_Encrypt`/`Decrypt`, `C_Sign`/`Verify`, `C_Digest`, `C_DeriveKey`, `C_Wrap`/`Unwrap`, `C_SetPIN` (propre) |

Services anonymes (pré-login) :

| Service          | But                                  |
|------------------|--------------------------------------|
| `C_Initialize`   | Bring-up du module (1×/processus)    |
| `C_GetInfo`      | Identité du module                  |
| `C_GetSlotList`  | Énumérer les slots                  |
| `C_GetSlotInfo`  | État du slot                        |
| `C_GetTokenInfo` | État du token (compteurs PIN inclus)|
| `C_OpenSession`  | Ouvrir session pour login           |
| `C_CloseSession` | Fermer une session                  |
| `C_GetMechanismList` | Lister les CKM_* dispatchables  |
| `C_GetMechanismInfo` | Flags et plage de clés par mécanisme |

## 2. Workflow opérateur commun

```c
#include <pkcs11.h>

CK_FUNCTION_LIST_PTR p11;
C_GetFunctionList(&p11);          /* chargé depuis libfreehsm.so */
p11->C_Initialize(NULL);          /* déclenche integrity check + KAT   */

CK_SESSION_HANDLE s;
p11->C_OpenSession(slot, CKF_RW_SESSION|CKF_SERIAL_SESSION,
                    NULL, NULL, &s);
p11->C_Login(s, CKU_USER, (CK_UTF8CHAR_PTR)pin, strlen(pin));

/* ... appeler C_GenerateKey, C_Encrypt, etc. ... */

p11->C_Logout(s);                  /* zéroïse la DEK dans cette session  */
p11->C_CloseSession(s);
p11->C_Finalize(NULL);
```

Après `C_Finalize`, le processus ne doit appeler aucun autre `C_*` avant un nouveau `C_Initialize`. Le faire retourne `CKR_CRYPTOKI_NOT_INITIALIZED (0x190)`.

Terminer tous les threads qui ont appelé le module avant `C_Finalize` et `dlclose`. OpenSSL garde de la mémoire pour chaque thread et la libère à la fin du thread : un thread qui se termine après le déchargement de la bibliothèque lui fait lire de la mémoire déjà libérée, ce qui peut faire planter le processus.

## 3. Conseil pour le choix des mécanismes

| Cas d'usage                              | Mécanisme recommandé                       |
|------------------------------------------|--------------------------------------------|
| Chiffrement symétrique au repos          | `CKM_AES_GCM` (IV 96 bits, tag 128 bits) — **pas** `CKM_AES_CBC_PAD`, cf. §3.1 |
| Chiffrement symétrique en transit        | `CKM_AES_GCM` ou `CKM_AES_CCM`             |
| Authentification symétrique              | `CKM_SHA256_HMAC` ou `CKM_AES_CMAC`        |
| MAC streaming (gros messages)            | `CKM_SHA256_HMAC`, `CKM_AES_CMAC` ou `CKM_KMAC128` / `CKM_KMAC256` en plusieurs parties (`C_SignUpdate`). Les deux mécanismes KMAC ont les valeurs du projet PKCS#11 v3.3 ; PKCS#11 v3.2 n'en a aucun. Prendre une clé d'au moins 128 bits avec KMAC128 et 256 bits avec KMAC256. |
| Chiffrement de stockage par secteur ou bloc | `CKM_AES_XTS` avec une clé `CKK_AES_XTS`, le tweak désignant le secteur — confidentialité seulement, cf. §3.1 |
| Signature asymétrique (classique)        | `CKM_SHA384_RSA_PKCS_PSS` ou `CKM_ECDSA_SHA384` |
| Signature asymétrique (PQ)               | `CKM_ML_DSA` (jeu paramètre ML-DSA-65)     |
| Signature asymétrique (PQ, pré-hachage)  | `CKM_HASH_ML_DSA_<hash>`, ou `CKM_HASH_ML_DSA` quand l'appelant hache |
| Signature à base de hachage, vérification | `CKM_HSS` (RFC 8554, SP 800-208) avec une clé publique `CKK_HSS` importée par `C_CreateObject`. Vérification seulement : la signature HSS a un état et le module ne signe pas. Le mode strict ne l'offre que si le fournisseur d'OpenSSL a LMS (OpenSSL 3.6+, `enable-lms`). |
| Signature asymétrique (hybride)          | **Retiré.** `CKM_HYBRID_ED25519_ML_DSA_65` a été désannoncé le 2026-09-24 (#17) : les deux composants signaient le message nu et les résultats étaient concaténés, de sorte que la moitié Ed25519 s'extrait comme signature autonome valide — le défaut de non-séparabilité que draft-ietf-lamps-pq-composite-sigs §2.2 existe pour empêcher. `CKM_COMPOSITE_MLDSA65_ED25519` le remplace, dans le profil `all-mechanisms` uniquement. |
| Encapsulation de clé (classique)         | `CKM_ECDH1_DERIVE` sur P-256/384 ; X25519/X448 par le même mécanisme avec une clé `CKK_EC_MONTGOMERY`, dans le profil `all-mechanisms` avec `FHSM_INTEGRITY_ALLOW_UNSIGNED=1` uniquement (le fournisseur FIPS d'OpenSSL que charge un module signé n'a aucune des deux courbes). PKCS#11 ne définit pas de `CKM_X25519_DERIVE`. |
| Encapsulation de clé (PQ)                | `CKM_ML_KEM` (jeu paramètre ML-KEM-768)    |
| Encapsulation de clé (hybride)           | **Retiré.** `CKM_HYBRID_X25519_ML_KEM_768` a été désannoncé le 2026-09-24 (#17) ; aucun organisme de normalisation ne spécifie cette construction. Utilisez `CKM_ML_KEM` et un échange classique séparément si vous avez besoin des deux. |
| Dérivation KEK par mot de passe          | `CKM_PKCS5_PBKD2` avec ≥ 200 000 itér.     |
| Dérivation de clé protocole              | `CKM_HKDF_DERIVE` (SHA-256+)               |

Un module construit avec `PROFILE=nist-approved-only` n'offre pas du tout les mécanismes non approuvés (`CKM_MD5`, `CKM_DES3_CBC`, `CKM_RSA_PKCS`...) : ils sont absents de `C_GetMechanismList`, et tout appel qui en nomme un répond `CKR_MECHANISM_INVALID (0x70)`. Les versions précédentes de ce guide indiquaient `FHSM_RV_FIPS_NOT_APPROVED (0x80000003)` ; aucun appel PKCS#11 ne rend ce code pour un mécanisme. Le mode strict (§7bis) fait de même dans une construction `all-mechanisms`.

### 3.1 Approuvé ne veut pas dire adapté à votre usage

Deux mécanismes de la liste approuvée portent une réserve que l'approbation FIPS
n'exprime pas, parce que l'approbation porte sur l'algorithme et la réserve porte
sur le protocole que vous construisez avec. Les deux sont utilisables et aucun
n'est un défaut du module ; le choix vous revient.

**`CKM_AES_CBC_PAD` est un oracle de padding.** Le déchiffrement indique à
l'appelant si le padding PKCS#7 était bien formé — `CKR_OK` quand oui,
`CKR_ENCRYPTED_DATA_INVALID` quand non. Ce seul bit, répété sur des chiffrés
choisis, permet de reconstituer le clair octet par octet (Vaudenay 2002 ;
POODLE, CVE-2014-3566). C'est inhérent : CBC-PAD ne porte aucun tag
d'authentification, donc `C_Decrypt` ne peut pas distinguer « corrompu » de
« pas pour vous » sans dire lequel, et renvoyer du clair aléatoire à la place
serait pire pour tout appelant honnête.

Mesuré sur ce module : 99,6 % des chiffrés corrompus sont refusés, et les 0,4 %
qui déchiffrent sont ceux dont le dernier bloc aléatoire porte par hasard un
padding valide — c'est le taux théorique de toute implémentation correcte. Le
module se comporte comme spécifié. L'exposition est dans le protocole.

> **Utilisez `CKM_AES_GCM` ou `CKM_AES_KEY_WRAP` partout où un attaquant peut
> soumettre des chiffrés de son choix et observer si le déchiffrement a
> réussi.** `CKM_AES_CBC_PAD` convient aux données que vous déchiffrez pour
> vous-même — un fichier au repos, une sauvegarde — sans adversaire aux
> commandes du déchiffrement.

**`CKM_AES_CBC` et `CKM_AES_CTR` n'offrent aucune intégrité.** Pas d'oracle,
puisqu'il n'y a pas de padding à vérifier, mais aucune détection d'altération
non plus : sous CTR, un bit retourné dans le chiffré retourne le bit
correspondant du clair, silencieusement. Associez-les à un `CKM_SHA256_HMAC` sur
le chiffré (encrypt-then-MAC, RFC 7366), ou prenez `CKM_AES_GCM` qui fait les
deux en une passe. Il en va de même pour `CKM_AES_OFB`, les modes CFB,
`CKM_AES_CTS` et `CKM_AES_XTS`, et pour `CKM_CHACHA20` sans Poly1305 :
`CKM_CHACHA20_POLY1305` en est la forme authentifiée.

Voir R2 dans `docs/PKCS11_CHECK_FINDINGS.md` pour la mesure, et
`tests/test_cbc_pad_oracle.c` pour le garde-fou de non-régression.

### 3.2 À travers `p11-kit server`, moins de mécanismes atteignent le module

Une application qui atteint le token par `p11-kit server` et
`p11-kit-client.so` ne voit que les mécanismes que la couche RPC de p11-kit
sait transporter. Le module n'y est pour rien : un appel que p11-kit ne
transporte pas est refusé avec `CKR_MECHANISM_INVALID` avant de quitter le
client, et le log d'audit n'enregistre rien.

Ce qui passe dépend de la version de p11-kit (vérifié le 2026-09-30) :

| p11-kit | mécanismes post-quantiques transportés |
|---|---|
| 0.26.5 et antérieures (toutes les versions publiées à ce jour) | aucun |
| `master` depuis le 2026-09-08 (PR #745, commit `63c7bc4f`) | `CKM_ML_KEM`, `CKM_ML_DSA`, `CKM_SLH_DSA` et leurs générateurs de paires de clés, HashML-DSA et HashSLH-DSA |
| toute version | pas `CKM_COMPOSITE_MLDSA65_ED25519` |

Jusqu'à une version de p11-kit postérieure à 0.26.5, l'accès distant est donc
réservé à RSA, ECDSA, AES et HMAC. Le composite reste exclu même ensuite : son
code point est défini par le fournisseur, et p11-kit transporte les mécanismes
qu'il nomme. Une modification qui transporte tout mécanisme pris sans
paramètre, composite compris, est proposée en amont comme PR #779 de p11-kit
et n'est pas fusionnée. L'issue #778, qui signalait la limite, a été close
comme résolue le 2026-09-18 par #745.

Vérifiez ce que transporte le p11-kit installé plutôt que de vous fier à ce
tableau ; `docs/P11_KIT_REMOTING.md` contient la mesure et la mise en place.

## 4. Conseils de sécurité (actionnables par opérateur)

### 4.1 Gestion des PIN

- Le module accepte des PIN de **4 à 64 octets** (`FHSM_PIN_MIN_LEN` et `FHSM_PIN_MAX_LEN`, à la compilation ; `C_GetTokenInfo` annonce les mêmes bornes dans `ulMinPinLen` et `ulMaxPinLen`). Quatre est un plancher, pas un conseil : au moins 8, et pour un déploiement HVA au moins 12, avec majuscules, minuscules, chiffres et ponctuation. Les versions précédentes de ce guide disaient que le module imposait 8 ; il ne l'a jamais fait.
- Jamais réutiliser un PIN entre slots. Le throttle est par-slot.
- Après **5 échecs consécutifs**, le rôle est verrouillé. Le PIN USER est déverrouillé par le SO via `C_InitPIN`. **Un PIN SO verrouillé ne se déverrouille pas :** `C_InitToken` sur un token initialisé demande le PIN SO actuel et répond lui aussi `CKR_PIN_LOCKED` (`fhsm-token init --force` passe par le même appel). Le retour possible est une sauvegarde de `{tokens_dir}/slot{N}.tok` faite avant le verrouillage (§4.5), ou la suppression de ce fichier et l'initialisation d'un token neuf, vide. Organiser la garde du PIN SO en conséquence.

### 4.2 Gestion du throttle

Après un échec, la tentative suivante --- `C_Login`, `C_InitToken` sur un token initialisé, ou une ré-authentification `CKU_CONTEXT_SPECIFIC` --- attend la fin du délai (500 ms, doublé à chaque nouvel échec, 60 s au plus), puis examine le PIN. L'appel dure plus longtemps ; il n'échoue pas.

Jusqu'à la 2.5.0, une telle tentative retournait `FHSM_RV_PIN_THROTTLED (0x80000004)` et le client devait attendre puis réessayer. Le délai étant ré-imposé à chaque chargement du token, un client en ligne de commande, qui charge le token et présente le PIN quelques millisecondes plus tard, était refusé à chaque fois : après un mauvais PIN, le bon ne passait plus dans un nouveau processus. Une tentative de PIN ne retourne plus ce code.

Marteler à travers le throttle ne change pas le résultat ; le cooldown survit au redémarrage du processus.

### 4.2b Où vit le log d'audit

**Ne placez pas le log d'audit sur `tmpfs`, et vérifiez au lieu de supposer.**

La garantie du log est qu'une ligne est durable avant que l'opération qu'elle
enregistre ne retourne — voir `docs/AUDIT_DURABILITY.md`. Sur un système de
fichiers volatile, `fdatasync` retourne immédiatement sans barrière, donc la
garantie est silencieusement absente : rien n'échoue, rien n'est journalisé à
ce sujet, et le log paraît parfaitement normal jusqu'à ce qu'une coupure de
courant en emporte la fin.

C'est facile à faire par accident. `/tmp` est en `tmpfs` par défaut sur Debian
actuel, et `FHSM_AUDIT_LOG` peut pointer le log ailleurs que dans le répertoire
des tokens. Le symptôme est un log d'une rapidité invraisemblable :

```
make tests/bench_fsync_floor
./tests/bench_fsync_floor /var/lib/freehsm       # là où le log vivra
```

C'est le contrôle le plus court et il n'implique pas le module : un append, un
`fdatasync`, répétés. Il nomme le système de fichiers mesuré, imprime la
distribution, et **sort non nul si la barrière a retourné trop vite pour avoir
atteint un stockage stable.** Utilisez son code de sortie dans un script de
provisionnement ; un message qu'un opérateur doit lire est un message qu'un
opérateur peut manquer.

```
  filesystem   ext4 on /dev/sdc (/sessions)
  min             2.058 ms
  p50             2.553 ms
  ...
```

contre, sur `tmpfs` :

```
  NOT A DURABILITY MEASUREMENT.
  A barrier that returns in 0.000 ms did not reach stable storage -- this is
  tmpfs, where fdatasync is a no-op.
```

Une barrière durable coûte des millisecondes sur le stockage mesuré jusqu'ici.
Des microsecondes signifient qu'aucune barrière n'a eu lieu. `tests/bench_audit_rate`
mesure la même chose à travers le module si vous voulez aussi le coût propre du
log, mais l'outil de plancher est celui à lancer en premier : il n'échoue que
pour une seule raison.

**Un flux n'a aucune barrière, à dessein.** Si `FHSM_AUDIT_LOG` désigne autre
chose qu'un fichier ordinaire — `/dev/null`, un FIFO lu par un collecteur de
journaux — le module y écrit chaque ligne telle quelle et ne rend rien durable ;
`C_Initialize` le signale sur stderr. La durabilité est alors l'affaire du
lecteur. Jusqu'à la 2.10.0, le module prenait quand même une barrière sur le
flux, `fdatasync` y échouait, et le module s'arrêtait à son premier événement.

**Désactiver le journal**, c'est `FHSM_AUDIT=off`, et seul un module compilé
avec `-DFHSM_AUDIT_MANDATORY=0` l'accepte ; la construction par défaut refuse
de démarrer (`docs/AUDIT_DURABILITY.md`). Le §8 l'interdit dans la
configuration certifiée. Un module dont le journal est coupé, ou envoyé sur
un flux (`/dev/null`, un FIFO), le dit dans la description de bibliothèque
que rend `C_GetInfo`, et qu'affichent `pkcs11-tool --show-info` et
`fhsm-token info` : `FreeHSM C - AUDIT OFF`, ou `FreeHSM C - TEST, AUDIT OFF`
sous le contournement d'intégrité. La note sur stderr au démarrage est
toujours écrite, mais stderr se perd facilement.

La même prudence vaut pour un hyperviseur qui acquitte les barrières sans les
honorer ; le cache d'E/S hôte de VirtualBox fait exactement cela, et **aucun
outil ici ne peut voir au travers.** Un hyperviseur qui ment produit un chiffre
en millisecondes plausible et aucun avertissement d'aucune sorte. Si la garantie
compte, le stockage doit être digne de confiance à un niveau inférieur à ce
module.

### 4.2c Le log est un ensemble de fichiers, pas un fichier

Chaque ouverture du module crée son propre log, `audit.log.NNNNNN`, parce qu'une
chaîne de hachage a exactement un auteur : deux processus partageant un fichier
reprenaient chacun la chaîne depuis sa queue et se croyaient chacun le successeur
de la même ligne, ce qui la détruisait. Deux outils ordinaires lancés en même
temps y suffisaient.

Pour vous, cela signifie :

```
freehsm-audit verify /var/lib/freehsm/audit  <audit_key_hex>
```

Un répertoire vérifie chaque log numéroté qu'il contient, **et signale les trous
dans la numérotation**. Un trou signifie qu'un fichier a été retiré : chaque
chaîne restante se vérifie encore isolément, donc la numérotation est la seule
chose qui montre la suppression. Des numéros manquants à la *fin* ne laissent pas
de trou — c'est la même troncature de fin de log décrite en §4.3, pas une
faiblesse nouvelle.

Deux conséquences à anticiper :

* **Un redémarrage laisse un nouveau fichier.** Un démon redémarré trois fois
  laisse trois logs. Archivez l'ensemble, pas le fichier.
* **Entre deux fichiers, seul l'horodatage ordonne les événements.** À
  l'intérieur d'un fichier, `seq` fait foi ; entre fichiers vous fusionnez sur
  `ts`, qui est une horloge murale et peut être déplacée par quiconque peut
  régler l'horloge. Tenez-en compte en reconstruisant un incident à travers un
  redémarrage.

### 4.3 Revue du log d'audit

> **Le journal d'audit est produit, et la chaîne est vérifiable.**
> L'avertissement qui figurait ici — aucun journal écrit, contrôle sur lequel
> il ne fallait pas compter — ne s'applique plus. `C_Initialize` ouvre le
> journal, la chaîne survit aux redémarrages, une écriture ratée verrouille le
> module en `ERREUR`, et les deux vérificateurs détectent une entrée modifiée,
> supprimée, insérée ou réordonnée.
>
> Depuis la 2.11.0, un résultat ne quitte pas le module avant que sa ligne soit
> durable : si l'écriture ou son `fdatasync` échoue, l'appel qui l'a écrite
> échoue avec `CKR_FUNCTION_FAILED` et ne rend rien (ni signature, ni texte
> clair, ni valeur de clé, ni `CKR_OK` pour une vérification), et le module
> passe en `ERREUR`. Tout appel qui rend un résultat écrit une ligne, y compris
> les opérations en plusieurs appels et les vérifications de MAC ; la lecture
> d'une valeur de clé en clair écrit `key_value_read`, une clé générée
> `generate_key` ou `generate_keypair`, et le condensat d'une clé
> (`C_DigestKey`) `digest`.
>
> Trois limites subsistent, à connaître avant de s'appuyer sur ce contrôle :
>
> 1. **Un journal tronqué à la fin n'est pas détecté**, et ne peut pas l'être
>    depuis le seul fichier : ce qui reste est une chaîne plus courte qui se
>    vérifie parfaitement, indistinguable d'un journal qui se serait arrêté là.
>    Atténuation : l'archivage (étape 3) et la comparaison du nombre d'entrées
>    entre deux archives — un `seq` qui recule est le signal.
> 2. **Un échec d'intégrité ou de KAT au démarrage n'est pas journalisé.** Le
>    journal s'ouvre après la couche cryptographique, parce que chaîner une
>    entrée exige HMAC. Si l'auto-test échoue, les primitives qui
>    authentifieraient l'entrée sont celles qui viennent d'échouer. Le module
>    verrouille en `ERREUR` et refuse tout, donc la condition reste observable
>    — mais la raison ne sera pas dans le journal. Lire la sortie d'erreur du
>    processus et les drapeaux de `C_GetTokenInfo` dans ce cas.
> 3. **La clé de chaînage ne protège pas d'un root actif.** Scellée dans le
>    TPM, elle résiste à qui emporte le disque ou modifie la chaîne de
>    démarrage ; elle est descellée en mémoire du processus pour servir. Voir
>    §4.4.

Les journaux vivent dans `{tokens_dir}/audit.log.NNNNNN`, un par ouverture du
module (§4.2c), ou dans `$FHSM_AUDIT_LOG.NNNNNN` quand cette variable désigne
un fichier ordinaire ; chacun est chaîné par HMAC. Le SO DOIT :

1. Périodiquement (recommandé : hebdomadaire) vérifier la chaîne. Attention à
   la syntaxe : `verify` est une sous-commande et la clé d'audit de 32 octets
   est un argument obligatoire — le binaire s'appelle `freehsm-audit`, et
   `freehsm-audit-verify` n'existe pas.
   ```bash
   freehsm-audit verify /var/lib/freehsm <audit_key_hex_64>
   ```
2. Investiguer tout `login_fail` et `login_locked`, tout `state_transition`
   avec `"to":"ERROR"` (son `reason` dit ce qui a verrouillé le module), tout
   `key_value_read`, tout `store_zero_key` (§4.5b), tout
   `store_dek_repaired` (§4.5c), et les séries de lignes
   `verify` refusées avec
   `CKR_SIGNATURE_INVALID` (`0xc0`) ou `CKR_SIGNATURE_LEN_RANGE` (`0xc1`,
   mauvaise longueur) : des MAC ou signatures falsifiées qu'on
   essaie. `login_throttled` et `integrity_fail` sont définis mais ne sont plus
   écrits : une tentative de PIN attend la fin du délai au lieu d'être refusée
   (§4.2), et un échec d'intégrité au démarrage survient avant l'ouverture du
   journal (limite 2 ci-dessus).
3. Archiver mensuellement vers stockage immuable.

Une chaîne brisée est un **événement de sécurité critique** : le journal sur
disque a été altéré par quelqu'un ayant accès en écriture au répertoire
d'audit. Le vérificateur nomme la première ligne fautive et ce qu'il y a
trouvé — entrée modifiée, `prev_hmac` qui ne suit pas, ou `seq` décalé.
Prendre le système hors ligne et suivre la procédure d'incident (`SECURITY.md`).

### 4.4 La clé d'audit

La chaîne est authentifiée par une clé de 32 octets, provisionnée au premier
démarrage puis récupérée. Elle n'est **pas** dérivée de la DEK du token : le
journal ne serait alors écrivable qu'une fois connecté, et `login_fail` et
`login_locked` — des événements que l'étape 2 demande d'investiguer — ne
seraient jamais enregistrés.

| Emplacement | Quand |
|---|---|
| `{tokens_dir}/audit.key.tpm`, scellée | `FHSM_TPM_SEALING=1` et TPM présent |
| `{tokens_dir}/audit.key`, mode 0600 | sinon |

Le module refuse de démarrer plutôt que de se dégrader en silence :

* une clé lisible par le groupe ou par tous est refusée — une clé de chaînage
  que tout le monde peut lire est une chaîne que tout le monde peut forger ;
* un blob scellé qui ne se descelle pas est refusé, au lieu d'être remplacé
  par une clé neuve qui démarrerait silencieusement une seconde chaîne dans le
  même fichier ;
* un scellement demandé et indisponible est refusé, au lieu d'écrire la clé en
  clair.

Vérifier un journal exige cette clé. La lire avec `xxd -p -c 32
{tokens_dir}/audit.key` sur l'hôte, ou l'y desceller. **Un journal archivé sans
sa clé ne pourra pas être vérifié plus tard** — archiver les deux séparément,
et jamais sur le même support.

### 4.5 Sauvegarde de token

Les fichiers token sont chiffrés au repos sous PIN(s). Backups sûres seulement si :

- Utiliser `cp --preserve=mode,ownership,timestamps` (ou `rsync -a`).
- Stocker sur média chiffré (LUKS, tar GCM-chiffré, envelope KMS).
- Sauvegarder les journaux d'audit avec les fichiers token, et la clé d'audit (§4.4) à part des deux : la chaîne est authentifiée par cette clé, non par quoi que ce soit dans le fichier token, donc un journal n'est vérifiable que tant que sa clé existe.

### 4.5b Contenu chiffré sous une clé nulle

Jusqu'à la 2.5.0, un PIN faux pouvait laisser les objets d'un token chiffrés
sous une clé de 32 octets nuls. Quiconque peut écrire le fichier du token peut
aussi fabriquer un tel contenu : à partir de la 2.12.0, un login ne le charge
pas. Le PIN ouvre toujours le token, mais ses objets manquent, rien ne peut y
être ajouté, et le fichier n'est pas modifié. Le journal d'audit reçoit une
ligne `store_zero_key` qui dit `refused`, et stderr un avertissement avec le
numéro de série complet du token (`C_GetTokenInfo` n'a de place que pour ses
16 premiers caractères).

Ne récupérez ce contenu que si ce token a servi avec la 2.5.0 ou une version
antérieure et n'a pas été ouvert avec le bon PIN depuis. Sinon, considérez le
fichier comme altéré et restaurez une sauvegarde.

1. Copiez le fichier du token en lieu sûr.
2. Faites un seul login, en utilisateur, avec le numéro de série donné par
   l'avertissement :
   ```bash
   FHSM_RECOVER_ZERO_KEY_STORE=FHSM-0123456789abcdef \
     pkcs11-tool --module /chemin/vers/libfreehsm.so --login -O
   ```
   Les objets sont chargés et de nouveau chiffrés sous la clé du token. Ne
   posez cette variable nulle part de façon permanente.
3. Vérifiez que chaque objet listé est bien à vous. `CKA_TRUSTED` est effacé
   sur tous : le SO le repose là où il doit l'être.
4. Remplacez les clés. Quiconque a lu le fichier dans cet état a pu les
   déchiffrer.

### 4.5c Contenu chiffré sous une clé abîmée

De la 2.6.1 à la 2.11.0, avec OpenSSL avant 3.5.10 (ou une version 3.6 ou 4.0
sans le même correctif), le refus d'un blob `CKM_AES_KEY_WRAP_KWP` abîmé par
`C_UnwrapKey` pouvait effacer 8 octets de la clé du token en mémoire. Le
changement suivant enregistrait le contenu sous cette clé : le PIN ouvrait
encore le token, et une recherche répondait `CKR_USER_NOT_LOGGED_IN`.

À partir de la 2.12.0, le login suivant récupère ce contenu, sans rien à régler.
Le log d'audit a une ligne `store_dek_repaired`, et stderr un avertissement.
Copiez le fichier du token avant ce login.

Ces 8 octets pouvaient aussi être le début de la valeur d'une clé. Rien ne le
signale, et cette valeur ne se récupère pas. Après une ligne
`store_dek_repaired`, ou si une application a déballé des blobs venus de
l'extérieur avec une version touchée, vérifiez que chaque clé fonctionne encore
avec sa clé publique, sa valeur de contrôle ou un résultat connu, et restaurez
depuis une sauvegarde celles qui ne fonctionnent plus.

### 4.6 Discipline de logout

```c
p11->C_Logout(s);
p11->C_CloseSession(s);
```

`C_Logout` zéroïse la DEK en mémoire. `C_CloseSession` zéroïse les buffers de clés locaux à la session.

**Depuis la v2.3.0, le module applique les règles de login de PKCS#11 §5.6.** Le SO et le USER ne peuvent pas tenir le token en même temps : provisionner un token -- `C_Login` en SO, `C_InitPIN`, puis travailler en USER -- exige un `C_Logout` entre les deux logins, sinon `C_Login` répond `CKR_USER_ANOTHER_ALREADY_LOGGED_IN`. Avant la v2.3.0, le second login prenait le token sans rien dire. Un login SO est refusé tant qu'une session en lecture seule est ouverte (`CKR_SESSION_READ_ONLY_EXISTS`), et une session en lecture seule ne peut pas s'ouvrir pendant que le SO est connecté (`CKR_SESSION_READ_WRITE_SO_EXISTS`). Fermer la dernière session déconnecte le token, et le log d'audit l'enregistre comme un logout.

## 5. Référence des services (sélection)

### 5.1 `C_GenerateKey` (AES-256)

```c
CK_MECHANISM mech    = { CKM_AES_KEY_GEN, NULL, 0 };
CK_OBJECT_HANDLE key = 0;
CK_ULONG keylen      = 32;
CK_BBOOL true_       = CK_TRUE;
CK_ATTRIBUTE templ[] = {
    { CKA_VALUE_LEN, &keylen, sizeof(keylen) },
    { CKA_TOKEN,     &true_,  sizeof(true_)  },
    { CKA_ENCRYPT,   &true_,  sizeof(true_)  },
    { CKA_DECRYPT,   &true_,  sizeof(true_)  },
};
p11->C_GenerateKey(s, &mech, templ, 4, &key);
```

### 5.2 `C_Encrypt` (AES-GCM)

```c
CK_GCM_PARAMS gcm = {
    .pIv = iv, .ulIvLen = 12,
    .pAAD = aad, .ulAADLen = sizeof(aad),
    .ulTagBits = 128,
};
CK_MECHANISM mech = { CKM_AES_GCM, &gcm, sizeof(gcm) };

p11->C_EncryptInit(s, &mech, key);
p11->C_Encrypt(s, plaintext, plen, ciphertext, &clen);
```

`clen` en entrée est la capacité du buffer de sortie ; en sortie, c'est la longueur réelle du chiffré (longueur du clair + 16 pour le tag). Pour un traitement multipartes, utilisez `C_EncryptUpdate`/`C_EncryptFinal`. Avec `CKM_AES_CCM`, tout le résultat sort de `C_EncryptFinal`, et `ulDataLen` doit être la longueur exacte du message : voir `docs/MECHANISMS.md`.

Avec `C_EncryptMessage`, préférez le générateur d'IV `CKG_GENERATE`. Les générateurs à compteur repartent de zéro dans chaque processus, et un IV ne doit jamais servir deux fois avec la même clé : voir `docs/MECHANISMS.md`.

### 5.3 `C_Sign` (ECDSA-P-384 + SHA-384)

```c
CK_MECHANISM mech = { CKM_ECDSA_SHA384, NULL, 0 };
p11->C_SignInit(s, &mech, priv_key);
p11->C_Sign(s, msg, msg_len, sig, &sig_len);
```

## 6. Réponse aux erreurs

| `CK_RV` (hex) | Symbole                         | Action opérateur                                                |
|---------------|---------------------------------|-----------------------------------------------------------------|
| `0x00`        | `CKR_OK`                        | continuer                                                       |
| `0x05`        | `CKR_GENERAL_ERROR`             | vérifier syslog ; si récurrent, contacter vendor                |
| `0x06`        | `CKR_FUNCTION_FAILED`           | si tous les appels répondent désormais ceci, le module est en état ERROR (ci-dessous) : ne pas réessayer, lire le dernier `state_transition` du journal et redémarrer. Sinon, réessayer une fois |
| `0x60`        | `CKR_KEY_HANDLE_INVALID`        | handle expiré ; relancer la séquence                            |
| `0x70`        | `CKR_MECHANISM_INVALID`         | pas dans `C_GetMechanismList` ; choisir mécanisme approuvé      |
| `0xA0`        | `CKR_PIN_INCORRECT`             | retry avec bon PIN ; attention au throttle                      |
| `0xA4`        | `CKR_PIN_LOCKED`                | appeler le SO pour déverrouiller via `C_InitPIN`                |
| `0xB3`        | `CKR_SESSION_HANDLE_INVALID`    | ouvrir une nouvelle session                                     |
| `0x101`       | `CKR_USER_NOT_LOGGED_IN`        | `C_Login` d'abord                                               |
| `0x190`       | `CKR_CRYPTOKI_NOT_INITIALIZED`  | `C_Initialize` d'abord ; ne PAS appeler après `C_Finalize`      |
| `0x80000001`  | `FHSM_RV_KAT_FAILED`            | **Critique** : module halted ; ne pas réutiliser ; réinstaller  |
| `0x80000002`  | `FHSM_RV_INTEGRITY_FAILED`      | **Critique** : binaire altéré ; réinstaller depuis bundle vérifié |
| `0x80000003`  | `FHSM_RV_FIPS_NOT_APPROVED`     | bascule sur mécanisme approuvé                                  |
| `0x31`        | `CKR_DEVICE_MEMORY`             | tas sécurisé ou magasin d'objets plein : réduire l'inventaire de clés ou augmenter `secure_heap_kb` (AGD_PRE). Jusqu'à la 2.10.0, c'était `0x131` |
| `0x80000004`  | `FHSM_RV_PIN_THROTTLED`         | plus rendu par une tentative de PIN depuis la 2.5.1 : la tentative attend la fin du délai (§4.2). Avec une version plus ancienne, attendre et réessayer une fois |
| `0x80000008`  | `FHSM_RV_RNG_FAILURE`           | **Critique** : DRBG échoue auto-test ; redémarrer le processus  |
| `0x80000009`  | `FHSM_RV_PROVIDER_UNAVAILABLE`  | depuis `C_Initialize` seulement : un fournisseur OpenSSL requis n'a pas pu être chargé. Le module écrit la raison et la pile d'erreurs OpenSSL sur stderr. Après une mise à jour d'OpenSSL, voir AGD_PRE 3.3.1 |

Les erreurs critiques verrouillent l'état module ERROR : auto-test en échec, alarme d'un test de santé du DRBG, test de cohérence par paire en échec, ou ligne d'audit qui n'a pas pu être écrite ou rendue durable. Dès lors, tout appel rend `CKR_FUNCTION_FAILED` (`0x6`), sauf `C_Finalize` et les requêtes d'état (`C_GetInfo`, `C_GetSlotList`, `C_GetSlotInfo`, `C_GetTokenInfo`, `C_GetMechanismList`, `C_GetMechanismInfo`), et une opération déjà commencée ne se termine pas. La seule récupération est de redémarrer le processus (per FIPS 140-3 §7.10.5). L'opérateur DOIT aussi examiner le journal d'audit pour trouver la cause avant de relancer : la ligne `state_transition` vers `ERROR` porte la raison, sauf si c'est l'écriture d'audit elle-même qui a échoué, auquel cas regarder d'abord le stockage.

## 7. Maintenance routinière

| Fréquence | Tâche                                                                |
|-----------|----------------------------------------------------------------------|
| Quotidien | Confirmer santé `freehsm-bound-service` ; vérifier syslog            |
| Hebdo     | Vérifier la chaîne d'audit de chaque slot ; archiver si rotation     |
| Mensuel   | Rotation des PIN USER ; revue d'agrégats d'audit                     |
| Trimestriel | Tester `make repro` contre un checkout neuf                        |
| Annuel    | Re-lancer pen-testing ; mettre à jour pins OE.OS / OE.OPENSSL        |

## 7bis. Modes d'exécution

Deux réglages décident de ce que fait le module, et ce n'est pas la même chose :

* le **profil de construction** décide quels mécanismes existent. `PROFILE=nist-approved-only` ne compile que l'ensemble approuvé ; `PROFILE=all-mechanisms` les compile tous. `make show-profile` le nomme ;
* le **mode d'exécution** décide avec quelle rigueur un mécanisme existant est utilisé. Il est lu dans la variable d'environnement `FHSM_MODE`, sinon dans `mode =` de `/etc/freehsm/freehsm.conf`, et mis en cache à la première lecture : le changer après `C_Initialize` n'a aucun effet.

| Mode | Activation | Comportement |
|---|---|---|
| `permissive` (défaut) | rien, ou `FHSM_MODE=permissive` | Les seules règles du profil. |
| `strict` | `FHSM_MODE=strict` ou `mode = strict` dans la conf | Resserre ce qu'accepte une construction `all-mechanisms` : tailles de clé minimales approuvées (RSA et DH 2048 bits), clés privées toujours privées et sensibles, valeur d'une clé privée jamais lue en clair. Une construction `nist-approved-only` applique les tailles minimales quel que soit le mode ; les règles sur les clés privées ne suivent que le mode, donc y mettre aussi `strict`. |

Le mode strict refuse aussi les mécanismes que le NIST n'a pas approuvés, comme le fait la construction `nist-approved-only` : `C_GetMechanismList` ne les liste pas et un appel qui en nomme un répond `CKR_MECHANISM_INVALID`. Avant la 2.11.0, le mode strict les listait tous, et une construction `all-mechanisms` en mode strict en exécutait encore beaucoup (condensés SHA-1 et MD5, 3DES, chiffrement RSA PKCS #1 v1.5, signatures SHA-1 entre autres) : une vingtaine de contrôles ne lisaient que le profil de construction. Les anciennes graphies `fips` (= `strict`) et `legacy` / `default` (= `permissive`) sont encore acceptées, avec un avertissement qui nomme la nouvelle.

Pour une évaluation FIPS 140-3, l'opérateur DOIT utiliser une construction `PROFILE=nist-approved-only` **et** poser `FHSM_MODE=strict` (ou `mode = strict` dans la conf) avant tout `C_Initialize` (AGD_PRE, point 6 de la liste de contrôle).

### Sealing matériel (opt-in)

| Variable | Effet |
|---|---|
| `FHSM_TPM_SEALING=1` | À l'init du token, DEK scellée au TPM 2.0 (PCR 0-7). Fichier compagnon `{slot}.tok.tpm`. Au login : PBKDF2-unwrap + TPM-unseal doivent matcher. Un écart, ou un unseal en échec, refuse le login avec `CKR_DEVICE_ERROR` — **lire la note ci-dessous avant d'activer**. |
| `FHSM_INTEGRITY_ALLOW_UNSIGNED=1` | **DEV-ONLY** : bypass de la vérif d'intégrité — INTERDIT en production. |

#### Avant d'activer : le processus du module doit accéder au TPM

`FHSM_TPM_SEALING=1` fait appeler `tpm2` par le module, qui ouvre
`/dev/tpmrm0`. Sur Debian et Ubuntu ce nœud est `crw-rw---- root tss` : le
compte qui exécute l'application PKCS#11 doit donc appartenir au groupe `tss` :

```
id -Gn | tr ' ' '\n' | grep -qx tss || sudo usermod -aG tss "$(id -un)"
```

L'appartenance aux groupes est fixée à l'ouverture de session : une session déjà
ouverte ne la verra pas. `newgrp tss` donne le groupe au shell courant sans
déconnexion.

Ne pas contourner en lançant l'application en root. Les fichiers de token
seraient créés au nom de root et le service aurait ensuite besoin de root pour
chaque opération — une concession plus grande que celle qu'on évite.

Sans le groupe, tout appel TPM échoue sur une erreur de permission TCTI et le
module renvoie `CKR_DEVICE_ERROR` avec `tpm-unseal-failed` dans le journal
d'audit — le même signal que des PCR déplacés. Vérifier le groupe avant de
soupçonner les PCR.

#### Avant d'activer : le TPM doit avoir une cle primaire persistante

Le scellement s'appuie sur une cle primaire persistante au handle `0x81010001`.
**Le module ne la cree pas**, et si elle manque, tout scellement echoue. Rien ne
le disait jusqu'a ce que le chemin de scellement soit exerce pour la premiere
fois sur du vrai materiel ; c'est cet oubli qu'on corrige ici.

```
tpm2 readpublic -c 0x81010001            # presente ? sinon :
tpm2 createprimary -C o -g sha256 -G ecc -c /tmp/primary.ctx
tpm2 evictcontrol  -C o -c /tmp/primary.ctx 0x81010001
```

Le handle est fixe a la compilation (`TPM_PARENT_HANDLE` dans `src/fhsm_tpm.c`).
Un operateur dont le TPM utilise deja `0x81010001` pour autre chose n'a aucun
moyen de le signaler — cela a sa place dans `freehsm.conf`, ou ca n'est pas
encore.

`scripts/validate_tpm_sealing.sh` verifie la presence du handle, propose de le
provisionner, et exerce tout le cycle de scellement sur un TPM reel, y compris
le scenario de changement de PCR decrit ci-dessous. A lancer avant de confier
quoi que ce soit a `FHSM_TPM_SEALING`.

#### Ce qu'un changement de PCR implique pour vous (#109)

Le scellement lie la DEK aux PCR 0 à 7, qui mesurent le firmware et le début du
boot. Une mise à jour BIOS/UEFI, une rotation de clés Secure Boot, un changement
de bootloader ou de noyau en déplace au moins un. Le TPM refuse alors de rendre
la DEK scellée, et **tous les logins sur ce token échouent tant que vous n'agissez
pas**, même avec le bon PIN.

C'est le comportement attendu du boot mesuré, pas une panne. Le code retourné est
`CKR_DEVICE_ERROR`, volontairement distinct de `CKR_PIN_INCORRECT` :

| Retour | Signification | Que faire |
|---|---|---|
| `CKR_PIN_INCORRECT` / `CKR_PIN_LOCKED` | Le PIN était faux. | Gestion normale du PIN. |
| `CKR_DEVICE_ERROR` | Le PIN était bon ; c'est le côté TPM qui a échoué. | Voir ci-dessous. |

Trois causes produisent `CKR_DEVICE_ERROR`, que le journal d'audit distingue :

* `tpm-unseal-failed` — le TPM n'a pas pu libérer la clé. Presque toujours des PCR
  déplacés après une mise à jour de firmware ou de noyau ; aussi observé quand le
  TPM est absent ou que le resource manager ne tourne pas.
* `tpm-dek-mismatch` — le TPM a libéré une clé, mais ce n'est pas celle que
  contient le fichier token. Les deux devraient être identiques. **Traiter comme
  une substitution possible du fichier token ou du blob scellé, et enquêter
  avant d'aller plus loin.**
* `tpm-required-but-missing` — `FHSM_TPM_SEALING=1` mais ce token n'a pas de
  compagnon `.tpm`. Il a été créé sans scellement.

**Récupération après une mise à jour de firmware.** La DEK reste récupérable
depuis le fichier token avec le PIN : le scellement est un second facteur, pas
l'unique copie. Sauvegardez `{slot}.tok` et `{slot}.tok.tpm`, puis soit vous
revenez en arrière sur le firmware pour retrouver les valeurs de PCR scellées,
soit vous re-scellez le token sous les nouvelles mesures. Perdre le seul fichier
`.tpm` ne fait pas perdre le token ; perdre le fichier token, si.

**Un unseal en échec ne consomme plus de tentative de PIN.** Avant la v1.7.0 il en
consommait une, et le throttle s'aggravait avec, si bien qu'une simple mise à jour
de firmware verrouillait définitivement le token d'un opérateur qui n'avait rien
fait de mal. C'était un déni de service, il est corrigé. Un PIN réellement faux
compte, throttle et verrouille toujours comme documenté au §4.1.

**Faites une sauvegarde avant d'activer `FHSM_TPM_SEALING` sur un token qui
compte.**

### DRBG durci

`fhsm_rng_bytes` route via `fhsm_drbg_bytes` : seed multi-source (getrandom + RDRAND + /dev/urandom + jitter TSC), conditionneur SHA-384, health tests SP 800-90B (RCT + APT + CRNGT), reseed auto tous les 1 MiB ou 1 h. Toute alarme de health test latche le module en `FHSM_STATE_ERROR` et impose un redémarrage du service. Voir [`RNG.md`](RNG.md).

### Pair-wise consistency check

Chaque `C_GenerateKeyPair` est suivi d'un test de cohérence par paire avec la clé fraîchement générée, avant tout enregistrement : un aller-retour chiffrement-déchiffrement pour RSA, signature-vérification pour EC, EdDSA, ML-DSA et SLH-DSA, encapsulation-décapsulation pour ML-KEM, et un recalcul de la clé publique pour X25519/X448 et DH. Échec → ERROR latché et la clé n'est pas enregistrée. ~5 ms RSA-2048, sub-ms EC, ~50 ms SLH-DSA-128s.

## 8. Actions interdites

Les actions suivantes **invalident** la configuration certifiée et **font perdre** le certificat FIPS / CC :

- Faire tourner en mode `permissive` un déploiement réclamant la conformité FIPS 140-3 (`mode = permissive`, `FHSM_MODE` non défini sans `mode =`, ou l'ancienne graphie `legacy`), ou avec un module qui n'est pas construit avec `PROFILE=nist-approved-only`.
- Définir `FHSM_INTEGRITY_ALLOW_UNSIGNED=1` en production.
- Remplacer `libfreehsm.so` par tout autre binaire, même patché.
- Modifier tout fichier dans `/opt/freehsm/etc/`.
- Charger un provider OpenSSL autre que le provider FIPS validé.
- Désactiver la capacité `mlock` sur l'hôte.
- Désactiver l'audit : `FHSM_AUDIT=off`, ou une construction avec `-DFHSM_AUDIT_MANDATORY=0` (§4.2b), ou un journal d'audit sur `/dev/null`, un FIFO ou `tmpfs`.
- Opérer l'hôte sans accès physique contrôlé (viole OE.PHYS).
