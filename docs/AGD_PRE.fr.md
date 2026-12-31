# FreeHSM C — Procédures préparatoires (CC EAL4+ AGD_PRE.1)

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
**Audience :** administrateur système déployant la TOE pour la première fois
**Pré-requis :** accès root sur l'hôte cible ; familiarité avec PKCS#11

Ce document décrit comment recevoir, vérifier, installer et configurer la TOE jusqu'à son état opérationnel sécurisé. Après l'avoir parcouru, l'administrateur peut passer à `AGD_OPE.fr.md` pour l'exploitation quotidienne.

---

## 1. Pré-requis environnement opérationnel (OE)

La Cible de sécurité (`EAL4_PLUS.fr.md` §3.2) liste six objectifs OE. À confirmer **avant** installation :

| Identifiant OE | Exigence                                                       | Vérification                                                       |
|----------------|----------------------------------------------------------------|--------------------------------------------------------------------|
| **OE.OS**      | Linux ≥ 5.4 avec capacité `mlock`                              | `uname -r ; getcap /usr/local/lib/libfreehsm.so`              |
| **OE.STORAGE** | FS local avec `rename` atomique (ext4/xfs)                     | `findmnt -T /var/lib/freehsm -o FSTYPE`                            |
| **OE.OPENSSL** | OpenSSL ≥ 3.0 avec provider FIPS chargé et actif               | `openssl list -providers \| grep -A2 fips`                          |
| **OE.OP**      | Administrateur formé, contrôle des credentials d'authentification | (procédural — voir §6)                                          |
| **OE.PHYS**    | Hôte physiquement protégé (rack verrouillé / accès autorisé)   | (procédural — sécurité du site)                                    |
| **OE.HARDWARE** | CPU avec AES-NI (x86_64) ou ARMv8 Crypto Ext.                 | `grep aes /proc/cpuinfo \| head -1`                                |

Si une vérification échoue, **ne pas continuer** : la TOE n'entrera pas dans son état sécurisé revendiqué.

## 2. Vérification de livraison

La TOE est livrée comme quatre fichiers sur le serveur de distribution (`https://dist.freehsm.example/v1.0.0/`) :

```
libfreehsm.so
libfreehsm.so.sha256       # digest détaché, GPG-signé
freehsm-c-src.tar.xz
freehsm-c-src.tar.xz.sha256     # digest détaché, GPG-signé
RELEASE_NOTES.md
ACCEPTANCE.txt
Dockerfile.build.image-digest
```

### 2.1 Authentification du canal

Téléchargement obligatoire en **HTTPS** TLS 1.3 avec validation du certificat. Refuser les certificats auto-signés.

### 2.2 Authentification de l'origine

Vérifier que chaque `*.sha256` est signé par la clé de release dont l'empreinte est publiée sur le site du projet (et reproduite dans `ALC_CMC.fr.md` §7) :

```bash
gpg --import freehsm-release-pubkey.asc
gpg --verify libfreehsm.so.sha256
# Attendu : Good signature from "FreeHSM Release Manager <release@freehsm.example>"
gpg --verify freehsm-c-src.tar.xz.sha256
```

Refuser la livraison si l'une des signatures ne valide pas.

### 2.3 Vérification d'intégrité

```bash
sha256sum -c libfreehsm.so.sha256
# Attendu : libfreehsm.so: OK

sha256sum -c freehsm-c-src.tar.xz.sha256
# Attendu : freehsm-c-src.tar.xz: OK
```

### 2.4 Optionnel : rebuild depuis sources

L'assurance la plus forte est de rebuilder le binaire depuis l'archive source et confirmer la sortie bit-identique :

```bash
tar xf freehsm-c-src.tar.xz
cd freehsm-c-1.0.0-FIPS
make dist-verify     # rebuild deux fois dans Docker épinglé, assert SHA-256 identiques
```

Le SHA-256 du `libfreehsm.so` résultant DOIT correspondre à la valeur dans `libfreehsm.so.sha256`. Voir `REPRODUCIBLE_BUILD.fr.md`.

## 3. Installation

### 3.1 Arborescence

Créer l'arbre de production sous `/opt/freehsm` :

```bash
sudo install -d -o root -g root -m 755 /opt/freehsm/{lib,bin,etc}
sudo install -d -o freehsm -g freehsm -m 700 \
    /var/lib/freehsm/{tokens,audit,kek}
```

### 3.2 Installation du module

#### Le module ne requiert pas d'utilisateur dédié

À lire avant les commandes ci-dessous, parce que les commandes seules donnent
une impression fausse — et l'ont donnée à au moins un lecteur (issue #1).

FreeHSM est un module PKCS#11 ordinaire. **Tout utilisateur capable de lire le
`.so` et de lire/écrire un répertoire de tokens peut l'utiliser**, ce qui est
l'usage normal d'un module PKCS#11. Le répertoire de tokens vient de
`FHSM_TOKENS_DIR`, avec repli sur `/var/lib/freehsm/tokens` fixé à la
compilation. Pour un usage par utilisateur ou par application, pointez-le vers
un endroit que cet utilisateur possède :

```bash
FHSM_TOKENS_DIR="$HOME/.local/share/freehsm/tokens" \
    pkcs11-tool --module /opt/freehsm/lib/libfreehsm.so --show-info
```

L'utilisateur `freehsm` ci-dessous relève d'un **déploiement partagé,
multi-tenant** — typiquement `fhsm-service`, où un démon détient les tokens
pour le compte de plusieurs appelants et où les fichiers de token ne doivent
pas être lisibles par ces appelants. C'est une posture de déploiement pour ce
cas-là, pas une exigence du module. La suite de cette section suppose cette
posture, la configuration évaluée étant un déploiement en service ; adaptez si
la vôtre ne l'est pas.

```bash
sudo install -o root -g root -m 0755 libfreehsm.so \
    /opt/freehsm/lib/libfreehsm.so

# Déploiement partagé uniquement : un utilisateur non privilégié dédié sous
# lequel tourne le démon utilisant le HSM, propriétaire de /var/lib/freehsm.
sudo useradd -r -s /usr/sbin/nologin -d /var/lib/freehsm freehsm
```

Ne donnez pas `cap_ipc_lock` à la bibliothèque avec `setcap`, comme le disaient
des révisions antérieures de ce guide : Linux lit les capacités du programme
qu'il lance, jamais celles d'une bibliothèque, et la commande n'avait donc aucun
effet. Le §4.1 dit comment relever la limite de mémoire verrouillée.

### 3.3 Activation du provider FIPS OpenSSL

```bash
openssl list -providers
# Attendu :
#   fips
#     name: OpenSSL FIPS Provider
#     version: 3.0.13
#     status: active
```

Si le provider n'est pas actif, suivez `docs/REPRODUCIBLE_BUILD.md` §3 pour
reconstruire OpenSSL avec `enable-fips` et patcher `/etc/ssl/openssl.cnf` afin
de l'activer.

#### 3.3.0 Utilisez OpenSSL 3.5.7 ou plus récent — observé, non diagnostiqué

**Sur OpenSSL 3.5.6, `C_GenerateKeyPair` pour RSA-2048 échoue avec
`CKR_FUNCTION_FAILED` alors qu'EC, AES, HMAC et ECDH réussissent tous.** Le
même module, octet pour octet, génère correctement des clés RSA sur 3.5.7.

Signalé et isolé par un utilisateur externe (issue #5) sur plusieurs jours.
L'attribution est propre — entre l'exécution en échec et celle qui passe, seule
la version d'OpenSSL a changé — mais **la cause n'est pas établie**, et ce n'est
pas simplement « 3.5.6 n'en est pas capable » : `openssl genpkey -algorithm RSA
-provider fips` génère parfaitement une clé sur 3.5.6. L'échec ne survient qu'à
travers ce module, qui charge en outre le provider `base`, pose `fips=yes`
comme propriété par défaut et active le secure heap global d'OpenSSL. Quelque
chose dans cette combinaison est en cause ; quelle part, on l'ignore.

Un module construit contre 3.5.6 passera donc tous ses auto-tests et échouera à
la première génération de clé RSA. Si vous êtes en 3.5.6, mettez à jour avant
de déployer. Depuis la v2.0.2, le module imprime la pile d'erreurs propre à
OpenSSL sur ce chemin, de sorte que quiconque le rencontre peut transmettre la
raison plutôt que le symptôme.

#### 3.3.1 Après chaque mise à jour d'OpenSSL — `fipsmodule.cnf` doit être régénéré

**Refaites le §3.3 après toute mise à jour du paquet OpenSSL, avant toute autre
chose.** Une mise à jour remplace `fips.so` mais ne touche pas à
`fipsmodule.cnf`, qui contient le MAC du module *précédent*. Le provider échoue
alors son propre contrôle d'intégrité et n'apparaît tout simplement pas :

```bash
openssl fipsinstall -verify \
  -module /usr/lib/x86_64-linux-gnu/ossl-modules/fips.so \
  -in /etc/ssl/fipsmodule.cnf
# Module integrity mismatch
# VERIFY FAILED
```

Trois choses justifient une section plutôt qu'une ligne.

**FreeHSM ne vous le dira pas.** Un module signé charge le provider FIPS
pendant `C_Initialize`. Quand ce chargement échoue, `C_Initialize` retourne
`CKR_FUNCTION_FAILED` et n'imprime rien — contrairement aux échecs de clé
d'audit et de répertoire de tokens à côté, qui se nomment chacun. Observé le
2026-09-03 sur Debian 13, OpenSSL 3.5.6 → 3.5.7 : quarante minutes pour
atteindre une cause que le module connaissait déjà.

**`fipsinstall` ne peut pas réparer ce que votre configuration a déjà cassé.**
Il charge `fips.so` à travers l'`openssl.cnf` ambiant, qui active le provider
depuis le `fipsmodule.cnf` périmé ; le module entre en état d'erreur et l'outil
censé le réparer ne peut plus l'ouvrir :

```
Failed to load FIPS module
INSTALL FAILED
SELF_TEST_post:invalid state
```

Lancez-le hors de la configuration. Notez que `sudo` efface l'environnement :
l'affectation doit être à l'intérieur.

```bash
sudo env OPENSSL_CONF=/dev/null openssl fipsinstall \
  -module /usr/lib/x86_64-linux-gnu/ossl-modules/fips.so \
  -out /usr/lib/ssl/fipsmodule.cnf
openssl list -providers          # fips … status: active
```

**Il doit y avoir exactement un `.include`.** Un hôte peut accumuler deux
`fipsmodule.cnf` à des chemins différents, tous deux inclus depuis
`openssl.cnf` — `[fips_sect]` défini deux fois, et c'est le premier lu qui
gagne, qu'il soit le valide ou non. Vérifiez avant de régénérer, et n'en gardez
qu'un :

```bash
grep -n '^\.include' /etc/ssl/openssl.cnf
readlink -f /usr/lib/ssl        # si ce n'est pas /etc/ssl, les deux chemins sont deux fichiers
```

### 3.4 Vérification de l'identité du module

```bash
readelf -p .comment /opt/freehsm/lib/libfreehsm.so
# Attendu : GCC 12.2.0 ; binutils 2.40 ; (correspond aux pins de Dockerfile.build)

readelf -S /opt/freehsm/lib/libfreehsm.so | grep -A1 .fhsm_digest
# Attendu : une section read-only de 48 octets --- le digest d'intégrité embarqué
```

Si `.fhsm_digest` est tout à zéro, le module **n'a pas été signé** et refusera de s'initialiser en mode livraison :

```bash
objcopy -O binary --only-section=.fhsm_digest \
    /opt/freehsm/lib/libfreehsm.so /dev/stdout | xxd
# Attendu (signé)   : 48 octets hex --- le self-digest SHA-384
# Tout à zéro       : refuser le déploiement.
```

Extraire par nom de section plutôt que par offset. Cette section documentait un
`xxd -s 0x2000 -l 32` codé en dur jusqu'au 2026-09-26, faux sur deux points : le
digest est en SHA-384 et fait 48 octets depuis `4b91308`, et l'offset se déplace
avec le build — il vaut 0x4b2a0 dans le build courant. Un opérateur lançant
l'ancienne commande lisait 32 octets de données sans rapport et en concluait
« signé » ou « non signé ».

Un contrôle `readelf -p .gnu.version_d ... | grep -F "1.0.0-FIPS"` figurait aussi
ici. Le binaire n'a pas de section `.gnu.version_d` et ne porte plus de suffixe
`-FIPS` depuis la v2.0.0 : la commande ne pouvait qu'afficher du vide.

## 4. Configuration initiale

### 4.1 Configuration du module

`make install` écrit `/etc/freehsm/freehsm.conf`. C'est le chemin que le module
lit ; rien d'autre n'est consulté.

```
# Mode d'exécution : strict | permissive. Surchargé par FHSM_MODE.
# fips et legacy sont les anciennes orthographes et fonctionnent encore.
mode = strict

# Secure heap mlock(2)-é contenant la matière de clé, en Kio.
# Plage 64..65536, arrondie à la puissance de deux supérieure.
# Absente : 8192, ou 4096 si 8192 ne peut pas être verrouillé.
#secure_heap_kb = 8192
```

**Le secure heap et la limite de mémoire verrouillée.** Le tas est verrouillé en
mémoire : il compte donc dans `RLIMIT_MEMLOCK` (`ulimit -l`), 8 Mio sur la
plupart des systèmes, avec ce que le reste du processus a verrouillé. Le module
ne tourne jamais avec un tas qu'il n'a pas pu verrouiller :

- `secure_heap_kb` absente : le module prend 8192 Kio. Si cela ne peut pas être
  verrouillé, il prend 4096 Kio et l'écrit sur stderr. Si cela échoue aussi,
  `C_Initialize` répond `CKR_HOST_MEMORY`.
- `secure_heap_kb` présente : cette taille ou rien. `C_Initialize` répond
  `CKR_HOST_MEMORY` si elle ne peut pas être verrouillée.

Jusqu'à la 2.12.0, `make install` écrivait `secure_heap_kb = 8192`, et il ne
remplace pas un fichier existant. Retirez cette ligne, ou mettez-la en
commentaire, pour que le module puisse prendre le tas plus petit.

Chaque valeur privée ou sensible occupe la puissance de deux supérieure à sa
taille : une clé privée ML-DSA-87 occupe 8 Kio, et 4096 Kio en contiennent donc
environ 500. Au-delà, les appels répondent `CKR_DEVICE_MEMORY`. Pour un tas plus
grand, relevez ensemble la limite et `secure_heap_kb` : `LimitMEMLOCK=` dans une
unité systemd, ou `/etc/security/limits.conf` pour les sessions. Un service qui
détient `CAP_IPC_LOCK` (`AmbientCapabilities=CAP_IPC_LOCK`) n'est pas soumis à
la limite.

**Seules ces deux clés sont lues.** Des révisions antérieures de ce guide en
listaient neuf — `fips_strict`, `audit_mandatory`, `pin_max_failed`,
`pin_throttle_base_ms`, `pin_throttle_max_ms`, `pbkdf2_iterations`,
`tokens_dir`, `audit_dir` — à un chemin que le module n'ouvrait jamais. Aucune
n'avait le moindre effet. Un opérateur qui durcissait le module en éditant ce
fichier ne changeait rien (#128).

`audit_mandatory` est désormais réel, mais comme réglage de **build** et non
comme clé de configuration : `-DFHSM_AUDIT_MANDATORY=0` à la compilation décide
si cette installation peut tourner sans journal d'audit, et par défaut elle ne
le peut pas. C'est délibéré — c'est la décision du distributeur, pas celle de
l'opérateur, et une décision que l'opérateur pourrait éditer dans un fichier ne
serait pas celle du distributeur. Ce que l'opérateur contrôle, c'est
`FHSM_AUDIT=off`, et seulement là où le build l'autorise. Voir
`docs/AUDIT_DURABILITY.md`.

Les autres paramètres sont fixés à la compilation ou par l'environnement :

| Paramètre | Où il est fixé |
|---|---|
| Limite d'échecs PIN, courbe de throttle | compilation (`FHSM_PIN_MAX_FAILED` et les constantes de throttle) |
| Nombre d'itérations PBKDF2 | compilation, 200 000 |
| Répertoire des tokens | variable d'environnement `FHSM_TOKENS_DIR` |
| Ensemble des mécanismes approuvés | profil de build, `make generate PROFILE=nist-approved-only` |

Notez la portée de `mode` : il sélectionne le comportement KAT/dispatch. **Les
mécanismes que l'API PKCS#11 annonce et exécute sont fixés à la construction du
module** et ne peuvent pas être changés depuis ce fichier. Un déploiement qui
doit refuser les mécanismes non approuvés doit être construit avec
`PROFILE=nist-approved-only` — vérifiez avec `make show-profile`, qui imprime le
profil demandé, le profil pour lequel les sources générées l'ont été, et la
valeur `fhsm_build_fips_strict` relue depuis le binaire.

Ces valeurs sont les défauts avec lesquels le module est censé être validé.
**FreeHSM n'est pas actuellement validé FIPS 140-3** ; ce guide est écrit pour
la configuration soumise à validation, et changer ces valeurs placerait un
déploiement hors de cette configuration une fois la validation obtenue.
Augmenter `pbkdf2_iterations` est le seul changement conservateur entre-temps,
et il demande une reconstruction.

### 4.2 Vérification d'intégrité au premier démarrage

```bash
sudo -u freehsm pkcs11-tool \
    --module /opt/freehsm/lib/libfreehsm.so \
    --show-info
```

**Les slots rapporteront `uninitialized` et aucun token ne sera présent. C'est
correct à ce stade, pas un défaut.** Un slot FreeHSM détient un token une fois
qu'on en a créé un dedans ; jusque-là il n'y a rien à trouver, et
`C_GetSlotList` avec `tokenPresent = CK_TRUE` n'en retourne aucun. Cela surprend
qui a l'habitude de penser un token logiciel comme toujours présent — un lecteur
l'a rapporté exactement ainsi dans l'issue #3 — parce que « soft token » suggère
la permanence alors que le fichier n'existe pas encore. Le §4.3 le crée.

Si `C_Initialize` échoue lui-même, le module dit désormais pourquoi sur stderr :
module non signé, module altéré après signature, section `.fhsm_digest`
manquante, provider FIPS qui refuse de charger, répertoire de tokens
inutilisable — chacun se nomme. Si vous obtenez un code de retour nu sans
message, le build est antérieur à la v2.0.2 et la cause est l'une de ces cinq.

Extrait de sortie attendue :

```
Cryptoki version 3.2
Manufacturer     Simorgh Labs
Library          libfreehsm.so <version>
Using slot 0 with a present token (0x0)
```

Si `C_Initialize` retourne `0x00000005` (`CKR_GENERAL_ERROR`) ou `0x80000002`
(`FHSM_RV_INTEGRITY_FAILED`), le module a interrompu la POST. Examinez
`/var/log/syslog` et `/var/lib/freehsm/audit/boot.log` avant de réessayer. **Ne
tentez pas** de contournement : une POST en échec est imposée par FIPS et
signifie que le binaire n'est pas digne de confiance.

### 4.3 Initialisation du token (bootstrap CO)

```bash
read -s -p "SO PIN > " SO_PIN ; echo

sudo -u freehsm pkcs11-tool \
    --module /opt/freehsm/lib/libfreehsm.so \
    --init-token --label "prod-slot-0" --so-pin "$SO_PIN"
unset SO_PIN
```

### 4.4 Initialisation du PIN USER (délégué)

Le SO définit ensuite un PIN utilisateur pour l'opérateur quotidien. Le PIN USER DOIT différer du PIN SO.

```bash
sudo -u freehsm pkcs11-tool \
    --module /opt/freehsm/lib/libfreehsm.so \
    --so-pin "$SO_PIN" --init-pin --new-pin "$USER_PIN"
```

## 5. Atteindre l'*état opérationnel sécurisé*

La TOE est dans son état opérationnel sécurisé quand **tous** les éléments suivants sont simultanément vrais :

1. `C_Initialize` a retourné `CKR_OK`.
2. `fhsm_kat_results()` rapporte chaque primitive approuvée comme `passed=1`.
3. `fhsm_integrity_is_signed()` retourne 1.
4. L'état module (introspecté via l'aide vendeur `fhsm_state_get()`) est `INITIALIZED` ou `AUTHENTICATED`.
5. `/var/lib/freehsm/audit/slot0.audit.log` contient un événement `module_init` avec `result=OK`.
6. `mode = strict` est défini dans `/etc/freehsm/freehsm.conf`, **et** le module a été construit avec `PROFILE=nist-approved-only` — le fichier seul ne restreint pas l'ensemble des mécanismes (`make show-profile` confirme les deux). `mode = fips` est l'ancienne orthographe et fonctionne encore, avec un avertissement nommant son remplaçant.

   *Cette ligne demandait `fips_strict=true` jusqu'au 2026-09-26. Cette clé n'existe pas : le module ne lit que `mode` et `secure_heap_kb`. Un opérateur qui suivait cette liste cochait la case sans avoir rien activé.*


Si l'un de ces points est faux, le système n'est **pas** dans l'état certifié et doit être réinstallé avant toute exposition à des utilisateurs.

## 6. Responsabilités de l'opérateur (procédural)

L'administrateur confirme par écrit (trail d'audit) que :

- Les opérateurs sont formés sur `AGD_OPE.fr.md` avant d'obtenir des credentials.
- Les PINs sont transmis via canal authentifié et jamais écrits.
- Le log d'audit est passé en revue au moins hebdomadairement.
- Les sauvegardes des tokens sont effectuées avec les **mêmes contrôles d'accès** que le store live.

## 7. Portage Debian 13 (gcc-14 / dash / OpenSSL 3.5)

Cette section documente les écarts observés lors du portage d'une station de build Debian 12 / gcc-12 / OpenSSL 3.0 vers une cible Debian 13 / gcc-14 / OpenSSL 3.5. Le module reste reproductible sur les deux distributions ; les ajustements ci-dessous sont déjà incorporés à la branche `main`.

### 7.1 Compilation (gcc-14)

gcc-14 active par défaut plusieurs warnings que gcc-12 traitait silencieusement. La build étant en `-Werror`, chaque catégorie a été levée avec une correction ciblée :

| Warning | Cause | Remédiation |
|---|---|---|
| `-Wmissing-prototypes` sur les `C_*` | Symboles exportés sans déclaration locale | Forward-declarations marquées `FHSM_EXPORT` dans `src/fhsm_pkcs11.c` |
| `-Wstringop-truncation` sur `strncpy(dst, src, n-1); dst[n-1]=0` | gcc-14 refuse même le pattern « manuel sûr » | Remplacement par `snprintf(dst, n, "%s", src)` dans `fhsm_integrity.c` et `fhsm_state.c` |
| `-Werror=array-bounds` sur `memcpy(dst, "literal", 32)` | `_FORTIFY_SOURCE=2` détecte une lecture OOB quand le littéral est plus court que 32 | Helper `fhsm_pack_field(dst, src, n)` qui utilise `strlen()` empêchant l'inférence statique |
| `-Wmisleading-indentation` | Trois instructions sur une ligne dans `fhsm_dispatch_hybrid.c` | Découpage en trois lignes distinctes |
| `-Wredundant-decls` sur `dispatch_reject_fips` | Le générateur de table émettait deux fois la déclaration | Patch `scripts/gen_p11_thunks.py` (skip dans la boucle `extern`) |

### 7.2 Makefile et `dash`

`/bin/sh` pointe sur **`dash`** sur Debian (pas bash). `dash` refuse plusieurs constructions valides ailleurs :

- Heredoc `<<-EOF` multi-lignes combinés avec `if/then/fi` continués par `\`
- Substitution `$(...)` qui dépasse plusieurs lignes physiques

La cible `install` du `Makefile` a été réécrite sans `if/then/fi` ni heredoc, en utilisant `test X || command` et `printf '...\n...\n'` à la place. Aucun changement n'est nécessaire si l'on cible bash explicitement, mais le portage maintient la compatibilité dash pour faciliter le déploiement sur containers minimaux.

### 7.3 Provider FIPS OpenSSL 3.5

OpenSSL 3.5 fournit toujours le provider FIPS mais n'a pas de configuration installée par défaut sur Debian 13. Sans configuration, `OSSL_PROVIDER_load(NULL, "fips")` peut retourner un handle « actif » mais ne servir aucun algorithme — chaque KAT échoue alors et `C_Initialize` retourne `FHSM_RV_KAT_FAILED` (`0x80000001`).

**Activation du provider FIPS sur Debian 13 :**

```bash
# Localiser le module
sudo find / -name "fips.so" 2>/dev/null
# /usr/lib/x86_64-linux-gnu/ossl-modules/fips.so

# Générer fipsmodule.cnf (calcul du MAC d'intégrité du provider)
sudo openssl fipsinstall \
    -out /usr/lib/ssl/fipsmodule.cnf \
    -module /usr/lib/x86_64-linux-gnu/ossl-modules/fips.so

# Activer dans /etc/ssl/openssl.cnf : décommenter "fips = fips_sect" et
# inclure fipsmodule.cnf au début du fichier.
echo ".include /usr/lib/ssl/fipsmodule.cnf" | sudo tee -a /etc/ssl/openssl.cnf
sudo sed -i 's/^# fips = fips_sect/fips = fips_sect/' /etc/ssl/openssl.cnf

# Vérifier
openssl list -providers | grep -A2 fips
# Attendu :
#   fips
#     name: OpenSSL FIPS Provider
#     status: active
```

### 7.4 PBKDF2 et les seuils FIPS

OpenSSL 3.x FIPS provider applique les seuils NIST SP 800-132 § 5 sur PBKDF2 :

- mot de passe **≥ 14 octets**
- salt **≥ 16 octets** (128 bits)
- itérations ≥ 1000

Les vecteurs KAT du fichier `kat/fhsm_kat_vectors.c` ont été ajustés en conséquence (`"passwordPASSWORDpassword"` / `"saltSALTsaltSALTsalt"` à 200 000 itérations). Tout vecteur PBKDF2 ajouté ultérieurement doit respecter ces seuils sous peine de faire échouer la self-test FIPS.

### 7.5 Variable `FHSM_INTEGRITY_ALLOW_UNSIGNED`

Cette variable d'environnement bypasse `fhsm_integrity_verify()` **uniquement** si la section `.fhsm_digest` est entièrement nulle (build de développement non signé). Sur un build signé (digest non-nul), la variable est ignorée.

**Cas d'usage légitime :** debug d'un build développeur entre `make` et `make integrity`.

**Strictement interdit en production / sur build certifié.** L'opérateur de la TOE confirme à la livraison que la variable n'est définie nulle part dans `/etc/environment`, `/etc/profile.d/`, systemd unit files, ou cgroups :

```bash
sudo grep -r FHSM_INTEGRITY_ALLOW_UNSIGNED /etc/ /lib/systemd/ /usr/lib/systemd/ || \
    echo "OK : variable absente du PATH système"
```

### 7.5bis Variable `FHSM_KAT_ALLOW_FAIL`

Cette variable d'environnement, **uniquement effective si `FHSM_INTEGRITY_ALLOW_UNSIGNED=1` est aussi positionné**, permet à `fhsm_crypto_init()` de poursuivre l'initialisation même si un Known Answer Test (KAT) a échoué. Sa seule raison d'être est l'exécution d'harnais de test externes (Wycheproof, fuzz, interop) contre une image de développement non signée où la configuration de la couche `OpenSSL FIPS provider` est absente du conteneur.

**Cas d'usage légitime :** workflow `wycheproof.yml` dans un conteneur de build Debian-13 où le FIPS provider OpenSSL n'est pas configuré, donc certains KAT échouent par construction.

**Strictement interdite en production / sur build certifié** : FIPS 140-3 §7.10.2 impose que tout échec KAT latche l'état ERROR. Contrôle de pré-livraison :

```bash
sudo grep -r FHSM_KAT_ALLOW_FAIL /etc/ /lib/systemd/ /usr/lib/systemd/ || \
    echo "OK : variable absente du PATH système"
```

Quand le bypass est actif, `libfreehsm.so` émet sur `stderr` un avertissement explicite ainsi que la liste des KAT en échec, ce qui rend toute exécution audit-traceable et écarte toute confusion avec un build conforme.

### 7.6 Diagnostic : harnais KAT externalisé

`fhsm_kat_results()` est exporté (`visibility=default`) pour permettre à un harnais externe de lire le rapport KAT après `C_Initialize`, **sans** exposer de matière clé. Exemple d'utilisation à des fins de diagnostic uniquement :

```c
const fhsm_kat_result_t *r = fhsm_kat_results(&n);
for (size_t i = 0; i < n; ++i)
    printf("%-20s %s\n", r[i].algorithm, r[i].passed ? "PASS" : "FAIL");
```

Le rapport est produit par `tests/test_smoke`, livré dans la distribution. (Un `tests/kat_report.c` était nommé ici ; il n'a jamais été écrit.) En production, le rapport est aussi écrit dans le journal d'audit sous l'événement `FHSM_EV_KAT_REPORT` avec une signature HMAC du chaînage — pas besoin d'appeler le harnais.

### 7.7 Compatibilité ABI PKCS#11

Le binding C des structures PKCS#11 utilise `unsigned char` (= `CK_BYTE`) pour chaque champ d'un `CK_VERSION` (1 octet par champ, total 2 octets). Tout code utilisant `unsigned short` (2 octets/champ) provoque un décalage de 2 octets sur tous les champs en aval (`manufacturerID`, `libraryDescription`, etc.), avec pour effet visible que :

- `pkcs11-tool --show-info` affiche `Cryptoki version X.0` au lieu de `X.Y`
- les champs ASCII apparaissent vides parce qu'ils débutent par `\x00`

Cette règle est appliquée par revue de code (CC EAL4+ ALC_DVS.1 § procédure de revue) sur tout PR touchant `src/fhsm_pkcs11.c`.

## 8. Validation cryptographique end-to-end

Cette section décrit la procédure de vérification cryptographique opérationnelle : prouver, par interopérabilité avec une implémentation tierce, que le module produit des artefacts cryptographiques conformes aux standards. C'est l'équivalent du *Functional Acceptance Test* avant mise en production.

### 8.1 Test ECDSA-SHA256 : signature HSM, vérification OpenSSL externe

```bash
# 1. Génération de la paire EC P-256
sudo -u freehsm pkcs11-tool \
    --module /opt/freehsm/lib/libfreehsm.so \
    --slot 0 --login --pin "$USER_PIN" \
    --keypairgen --key-type EC:secp256r1 --label "val-ecdsa" --id 03

# 2. Signature du message
echo -n "operational validation test" > /tmp/msg.bin
sudo -u freehsm pkcs11-tool \
    --module /opt/freehsm/lib/libfreehsm.so \
    --slot 0 --login --pin "$USER_PIN" \
    --sign --mechanism ECDSA-SHA256 \
    --input-file /tmp/msg.bin --output-file /tmp/sig.bin \
    --id 03

# 3. Export de la clé publique
sudo -u freehsm pkcs11-tool \
    --module /opt/freehsm/lib/libfreehsm.so \
    --slot 0 --login --pin "$USER_PIN" \
    --read-object --type pubkey --id 03 \
    --output-file /tmp/pub.der

# 4. Validation par OpenSSL externe (provider default explicite car la
#    config FIPS-only ne charge pas le store loader)
sudo openssl pkeyutl -provider default -verify \
    -pubin -inkey /tmp/pub.der -keyform DER \
    -rawin -in /tmp/msg.bin -sigfile /tmp/sig.bin \
    -digest sha256

# Attendu : "Signature Verified Successfully"
```

### 8.2 Test RSA-PKCS-OAEP : chiffrement OpenSSL externe, déchiffrement HSM

Ce test prouve que la clé privée n'a jamais quitté le HSM en clair et que le module peut consommer un ciphertext produit ailleurs.

```bash
# 1. Génération de la paire RSA-2048
sudo -u freehsm pkcs11-tool \
    --module /opt/freehsm/lib/libfreehsm.so \
    --slot 0 --login --pin "$USER_PIN" \
    --keypairgen --key-type rsa:2048 --label "val-rsa" --id 04

# 2. Export de la clé publique
sudo -u freehsm pkcs11-tool \
    --module /opt/freehsm/lib/libfreehsm.so \
    --slot 0 --login --pin "$USER_PIN" \
    --read-object --type pubkey --id 04 \
    --output-file /tmp/pub-rsa.der

# 3. OpenSSL chiffre un payload avec RSA-OAEP-SHA256
echo -n "ultra-secret-payload" > /tmp/plain.bin
openssl pkeyutl -provider default -encrypt \
    -pubin -inkey /tmp/pub-rsa.der -keyform DER \
    -pkeyopt rsa_padding_mode:oaep \
    -pkeyopt rsa_oaep_md:sha256 \
    -pkeyopt rsa_mgf1_md:sha256 \
    -in /tmp/plain.bin -out /tmp/ct.bin

# 4. Le HSM déchiffre
sudo -u freehsm pkcs11-tool \
    --module /opt/freehsm/lib/libfreehsm.so \
    --slot 0 --login --pin "$USER_PIN" \
    --decrypt --mechanism RSA-PKCS-OAEP --hash-algorithm SHA-256 \
    --input-file /tmp/ct.bin --output-file /tmp/recovered.bin \
    --id 04

# 5. Le plaintext doit être identique
sudo cmp /tmp/plain.bin /tmp/recovered.bin && echo "ROUND-TRIP OK"
```

### 8.3 Critères d'acceptation

Le module est *opérationnellement validé* quand **tous** les critères suivants sont vrais simultanément :

1. `pkcs11-tool --show-info` affiche `Cryptoki version 3.2 / Manufacturer Simorgh Labs`.
2. `pkcs11-tool --list-mechanisms` énumère au moins les 17 mécanismes FIPS-approved wired.
3. Le test §8.1 affiche `Signature Verified Successfully` — preuve qu'un tiers indépendant accepte la signature ECDSA produite par le module.
4. Le test §8.2 affiche `ROUND-TRIP OK` — preuve que la clé privée RSA reste interne au HSM et que le module déchiffre correctement un input externe.
5. `make integrity` rapporte un digest non-nul (= 32 octets hex) dans la section `.fhsm_digest`.
6. `fhsm_kat_results()` après `C_Initialize` rapporte `passed=1` pour les 15 KAT (6 smoke + 9 CAVP SHA-256).
7. Le journal d'audit contient des entrées `module_init` / `login_ok` /
   `sign` avec chaîne HMAC intacte. Ce critère était barré comme impossible à
   satisfaire ; il est rétabli, le journal étant désormais écrit et vérifiable.
   ```bash
   # la cle, sur l'hote
   KEY=$(xxd -p -c 32 /var/lib/freehsm/tokens/audit.key)
   freehsm-audit verify /var/lib/freehsm/tokens/audit.log $KEY
   freehsm-audit dump   /var/lib/freehsm/tokens/audit.log | head
   ```
   `verify` est une sous-commande et la clé est obligatoire. La sortie attendue
   est `verify: N records OK, chain intact` et un code de retour nul.

   Deux points à consigner dans le procès-verbal de réception plutôt qu'à
   découvrir plus tard : un journal tronqué à la fin n'est pas détecté, et un
   échec d'intégrité au démarrage n'y figurera pas. Voir `AGD_OPE.fr.md` §4.3.

### 8.4 Suite automatisée

Le script `tests/full_crypto_pkcs11.sh` automatise §8.1, §8.2 et étend à AES-GCM, AES-CBC-PAD, AES-CTR, AES-CMAC, SHA-{256,384,512}, HMAC-SHA-256, ECDH1-COFACTOR-DERIVE, ML-DSA. Lancer :

```bash
sudo install -m 755 tests/full_crypto_pkcs11.sh /tmp/fc.sh
sudo bash /tmp/fc.sh
```

Sortie attendue :
```
SUMMARY : N / N assertions PASS
```

Toute assertion `FAIL` doit être documentée et résolue avant la mise en production. Le préservé `tokens_dir` (path affiché en cas d'échec) permet d'inspecter l'état post-test pour diagnostic.

## 9. Désinstallation

```bash
sudo systemctl stop freehsm-bound-service
sudo shred -uvz /var/lib/freehsm/tokens/*.tok
sudo shred -uvz /var/lib/freehsm/audit/*.audit.log
sudo shred -uvz /var/lib/freehsm/kek/*.kek
sudo rm /opt/freehsm/lib/libfreehsm.so /opt/freehsm/etc/freehsm.conf
sudo rmdir /opt/freehsm/{lib,etc,bin}
sudo userdel freehsm
sudo rm -rf /var/lib/freehsm
```

`shred` est suffisant sur ext4/xfs sans copy-on-write. Sur btrfs / ZFS, faire en plus un trim ou rotation de clé de volume.
