# FreeHSM C — Référence des mécanismes PKCS#11 v3.2

> English version : [`MECHANISMS.md`](MECHANISMS.md) (auto-généré par `scripts/gen_p11_thunks.py`).

<!-- doc-twins: pointer -- ce fichier n'est pas une traduction de son jumeau
     mais un aiguillage vers lui ; scripts/check_doc_twins.py ne compare pas
     leurs revendications. -->

Ce document est **auto-généré** depuis la base de mécanismes de `scripts/gen_p11_thunks.py`. Le générateur produit uniquement la version anglaise — la table et les colonnes restent identiques quelle que soit la langue, et le vocabulaire technique (CKM, FIPS, NIST SP, RFC) est uniquement disponible en anglais dans les standards normatifs.

Ce wrapper français fournit le contexte général et les conventions de lecture ; pour la table complète et ses totaux, voir le fichier canonique [`MECHANISMS.md`](MECHANISMS.md), dont l'en-tête donne le nombre de mécanismes, d'approuvés et de non approuvés.

## Deux axes : profil de construction et mode d'exécution

- Le **profil de construction** décide quels mécanismes existent. Avec `PROFILE=nist-approved-only`, le générateur remplace le handler de chaque mécanisme non approuvé par `dispatch_reject_fips` : le mécanisme n'est pas annoncé par `C_GetMechanismList`, et tout appel qui le nomme répond `CKR_MECHANISM_INVALID`. Avec `PROFILE=all-mechanisms`, tous sont offerts. `make show-profile` nomme le profil.
- Le **mode d'exécution** (`FHSM_MODE=strict` ou `permissive`, ou `mode =` dans `/etc/freehsm/freehsm.conf`) resserre l'usage d'un mécanisme existant (tailles de clé minimales, clés privées privées et sensibles) et refuse à l'appel la plupart des non approuvés, pas encore tous ; seul le profil `nist-approved-only` les retire tous. Les anciennes graphies `fips` et `legacy` sont encore acceptées, avec un avertissement. Voir `AGD_OPE.fr.md` §7bis.

Les versions précédentes de ce fichier décrivaient un mode `fips` qui renvoyait `FHSM_RV_FIPS_NOT_APPROVED` et un mode `legacy` où DES, 3DES et RC4 répondaient `CKR_MECHANISM_INVALID` ; ce n'est plus ce que fait le module.

## Conventions de lecture de la table

- **Colonne « FIPS »** : `✅` = approuvé, `❌` = non approuvé (absent d'une construction `nist-approved-only`, offert dans `all-mechanisms`).
- **Colonne « Op »** : la catégorie d'opération PKCS#11 (`encrypt`, `decrypt`, `sign`, `verify`, `digest`, `keygen`, `keypair`, `wrap`, `derive`, `encap`, `decap`).
- **Colonne « Handler »** : le symbole C invoqué. Dans `nist-approved-only`, les non approuvés pointent vers `dispatch_reject_fips`.

## Renvois croisés

- La **source unique de vérité** est `scripts/gen_p11_thunks.py`.
- La **table de dispatch** est générée dans `src/gen/fhsm_dispatch.c`.
- Les **constantes CKM_*** publiques sont générées dans `include/fhsm_pkcs11_mechanisms.h`.
- La §4 de `FIPS_140_3.fr.md` liste les mêmes algorithmes approuvés groupés par famille — l'évaluateur peut faire un diff de ce document avec la version anglaise auto-générée pour confirmer la conformité.

## Localisation du générateur

La localisation française complète du `MECHANISMS.md` auto-généré est suivie comme amélioration future dans le tracker d'issues (label `i18n/mechanisms`). Tant qu'elle n'est pas implémentée, la version anglaise prévaut.
