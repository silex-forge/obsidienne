# Format du coffre d'Obsidienne — version 1

Version du document : 0.1.0 (2026-12-11). **Première spécification**, écrite
avant le code ; le jalon [O.1](../plans/o1-format-crypto.md) la construit et
fige ses vecteurs de test. Tout écart trouvé en construisant se corrige ici,
dans le même commit que le code. Décisions citées (**Dn**), attaques
(**Vn**), questions (**Qn**), abréviations (**[CPT]**, **[GÉ]**…) et sources
(**[Sn]**) : celles de la [conception](conception.md).

**Le format n'est pas encore figé.** Il porte le numéro 1 depuis la
première spécification et le garde tant qu'aucune version publiée ne le
déclare stable : ses octets ont changé une fois (0.2.2, dérivations
encadrées d'Onyx, §3) sans changer de numéro, parce qu'aucun coffre réel
n'existait. À partir de la version qui le déclarera stable, tout changement
d'octets prendra un nouveau numéro de format et un chemin de migration.

## 1. Propriétés exigées

| Propriété | Ce qu'elle veut dire ici | Comment elle est tenue | Preuve (O.1) |
|---|---|---|---|
| **Versionné** | chaque fichier commence par une magique de 8 octets et une version `u16` | version inconnue → `UnsupportedVersion`, jamais « au mieux » | `vecteurs_version_inconnue` |
| **Canonique** | une valeur a **un seul** encodage accepté | ordres stricts, aucune section inconnue, réservés à zéro, remplissage exact, longueurs exactes, aucun octet en trop | propriété `encode(decode(b)) == b` pour tout `b` accepté ; fuzzing |
| **Authentifié** | aucun octet n'est interprété avant d'être authentifié, sauf l'en-tête en clair, lui-même donnée associée | XChaCha20-Poly1305 ; l'en-tête entier est donnée associée ; empreintes des entrées dans le catalogue | `attaque_v13_octet_change` : chaque octet changé à tour de rôle → refus |
| **Résistant au retour arrière** | rendre un `head` ancien est détecté | génération + empreinte gardées hors du fichier (§7) ; versions des entrées liées par le catalogue | `attaque_v12_retour_arriere`, `attaque_v12_fourche`, `attaque_v12_entree_ancienne` |
| **Borné** | aucune entrée ne fait allouer ni calculer sans borne | plafonds nommés (§2.3) vérifiés **avant** allocation ; compteur de travail | `bornes_allocation`, `attaque_v18_parametres_argon2` |
| **Opaque** | rien de ce que l'utilisateur a écrit ne paraît en clair | tout clair est chiffré et complété à 256 octets ; noms de fichiers aléatoires | `vecteurs_aucun_clair` |

## 2. Conventions

### 2.1 Notation

- Entiers non signés, **petit-boutistes**, à largeur fixe : `u8`, `u16`,
  `u32`, `u64`. `[n]` : `n` octets bruts. `‖` : concaténation.
- `LE16(x)`, `LE32(x)`, `LE64(x)` : encodage petit-boutiste de `x`.
- Les chaînes ASCII entre guillemets (`"OBSIDIEN"`) sont leurs octets, sans
  terminateur.
- Une **section** est `tag ‖ longueur ‖ valeur` ; les étiquettes d'une même
  liste sont **strictement croissantes** (pas de doublon, pas de désordre) ;
  une étiquette inconnue est refusée (`UnknownSection`) : évoluer, c'est
  changer de version (D14).

### 2.2 Textes

Un **texte** est de l'UTF-8 valide (pas de forme surlongue, pas de
substitut), sans caractère de contrôle (U+0000 à U+001F, U+007F à U+009F),
sans contrôle bidirectionnel (U+061C, U+200E, U+200F, U+202A à U+202E,
U+2066 à U+2069), de longueur en **octets** bornée. Refus : `BadText`.
Obsidienne ne normalise pas : la normalisation NFC d'une phrase saisie est
faite par le chemin de saisie de Silex, le même que pour le mot de passe de
session ([CPT] §6.1, Q12). Les secrets (mots de passe, valeurs de champs)
sont des **octets** bornés, UTF-8 valide exigé, contrôles permis.

Un **identifiant d'application** suit la grammaire de Géode ([GÉ] §2.2) :
`[a-z0-9.-]`, 3 à 64 octets, au moins deux composants, ni début ni fin par
`.` ou `-`, pas de `..`.

Une **origine web** est en ASCII, `schéma "://" hôte [":" port]` :
schéma `https` ou `http` ; hôte en minuscules, composé d'étiquettes
`[a-z0-9-]` de 1 à 63 octets (A-labels IDNA déjà convertis, ni début ni fin
par `-`), séparées par `.`, 1 à 253 octets ; port décimal sans zéro de tête,
1 à 65 535, **absent s'il vaut le port par défaut du schéma** (443, 80).
Une seule écriture par origine : `https://exemple.org:443` est refusé
(`BadOrigin`), `https://exemple.org` est accepté.

### 2.3 Plafonds

Chaque plafond est une constante nommée du code, testée à la borne et à la
borne + 1.

| Constante | Valeur | Objet |
|---|---|---|
| `MAX_ENTRIES` | 4 096 | entrées d'un coffre |
| `MAX_CATALOGUE_PLAIN` | 4 Mio | clair du catalogue, remplissage compris |
| `MAX_ENTRY_PLAIN` | 64 Kio | clair du corps d'une entrée, remplissage compris |
| `MAX_HEAD_FILE` | 252 o + 4 Mio + 16 o | fichier `head` entier : borne de sa lecture |
| `MAX_ENTRY_FILE` | 84 o + 64 Kio + 16 o | fichier d'entrée entier : borne de sa lecture |
| `MAX_TITLE` | 256 o | titre |
| `MAX_USERNAME` | 256 o | identifiant |
| `MAX_LINKS` | 32 | liens d'une entrée |
| `MAX_LINK` | 253 o (application : 64 o) | origine ou identifiant d'application |
| `MAX_TAGS` / `MAX_TAG` | 16 / 64 o | étiquettes d'une entrée |
| `MAX_PASSWORD` | 1 024 o | mot de passe |
| `MAX_NOTES` | 32 Kio | notes |
| `MAX_FIELDS` / `MAX_FIELD_NAME` / `MAX_FIELD_VALUE` | 32 / 64 o / 1 024 o | champs personnels |
| `MAX_TOTP_SECRET` | 64 o | graine TOTP |
| `ARGON2_M_KIB` | 65 536 à 262 144 (64 à 256 Mio) | mémoire d'Argon2id |
| `ARGON2_T` | 3 à 4 | passes |
| `ARGON2_P` | 1 à 4 | voies |
| `PAD` | 256 o | granule du remplissage |
| `DECODE_BUDGET` | 2²⁰ unités | compteur de travail d'un décodage (une unité par section, enregistrement, lien, étiquette ou champ visité) |

Les bornes d'Argon2id sont celles d'Onyx (0.13.0), tenues **par
construction** : des paramètres n'existent que par `KdfParams::new`, qui
refuse tout ce qui en sort. Elles valent donc **en lecture** (avant tout
calcul et toute allocation : un en-tête hostile coûte au plus un essai à
256 Mio, quatre passes et quatre voies) **et en écriture** (un coffre écrit
peut toujours être relu). Le réglage d'un coffre renforcé neuf est
`KDF_DEFAULT` : 128 Mio, t = 3, p = 4. **Provisoire** : ce sont les valeurs
qu'Onyx propose pour une connexion (0,77 s au minimum mesuré sur une machine
chargée), pas encore figées.

## 3. Clés

**Notation.** Toute dérivation d'Obsidienne passe par `hkdf_sha512`
d'Onyx (conception d'Onyx, N8), qui encadre chaque morceau par sa longueur
sur 8 octets petit-boutistes :

```
HKDF_O(sel, [m₁, …, mₖ], domaine, [c₁, …, cⱼ])
    = HKDF-SHA-512(sel, IKM  = LE64(|m₁|) ‖ m₁ ‖ … ‖ LE64(|mₖ|) ‖ mₖ,
                        info = LE64(|domaine|) ‖ domaine ‖ LE64(|sel|) ‖ sel ‖ LE64(|c₁|) ‖ c₁ ‖ … ‖ LE64(|cⱼ|) ‖ cⱼ,
                        L = 32)
```

Le sel est la clé de l'extraction (RFC 5869) **et** il est répété dans
`info`, précédé de sa longueur, juste après le domaine : HMAC confond des
clés différentes (une clé courte est complétée de zéros, une clé plus longue
qu'un bloc est remplacée par son empreinte), et deux sels différents
doivent donner deux entrées différentes. Une matière d'entrée sans aucun
octet est refusée (`EmptyKeyMaterial`) ; le coffre n'en présente jamais.

Depuis 0.2.2 (Onyx 0.7.1) : jusque-là, IKM et `info` étaient de simples
concaténations, ambiguës ; **toutes les clés dérivées ont changé**, et les
coffres de test avec elles (aucun coffre réel n'existait). Depuis 0.2.11
(Onyx 0.13.0), le sel est encadré dans `info` : **toutes les clés dérivées
ont changé une seconde fois**, et les coffres de test ont été réengendrés.

### 3.1 VSK, remise par `accountd` (exigence X1)

```
VSK = HKDF-SHA-512(sel = "" , IKM = UMK,
                   info = "silex.service-key.v1" ‖ 0x00 ‖ "org.silex.vault" ‖ 0x00 ‖ LE32(uid),
                   L = 32)
```

Calculée par `accountd` (Silex), jamais par Obsidienne ; écrite ici pour que
les deux côtés s'accordent (concaténation simple : c'est la forme
d'`accountd`, à reformuler par lui s'il dérive par Onyx). Obsidienne ne connaît qu'un `[32]` opaque.

### 3.2 VWK, clé d'enveloppe du coffre

```
R   = Argon2id v0x13(mot de passe = phrase, sel = kdf_salt, m = kdf_m_kib, t = kdf_t, p = kdf_p, L = 32)   si REINFORCED
VWK = HKDF_O(vault_uuid, [VSK, R], "obsidienne.vwk.v1", [LE16(flags)])   si REINFORCED
VWK = HKDF_O(vault_uuid, [VSK],    "obsidienne.vwk.v1", [LE16(flags)])   sinon
```

Les drapeaux sont dans le contexte : un en-tête dont on aurait effacé
`REINFORCED` donne une autre VWK, et VK ne s'ouvre pas.

### 3.3 VK et clés dérivées

`VK` : 32 octets aléatoires tirés à la création du coffre. Changée
seulement par une rotation explicite (qui réenveloppe toutes les EK, §4.2
de la conception, O.2).

```
K_cat  = HKDF_O(vault_uuid, [VK], "obsidienne.catalogue.v1", [])
K_wrap = HKDF_O(vault_uuid, [VK], "obsidienne.entry-key.v1", [])
```

### 3.4 EK, clé d'entrée

`EK` : 32 octets aléatoires, **une par entrée et par version** (une nouvelle
version d'une entrée tire une nouvelle EK : jamais deux corps sous la même
clé, même avec des nonces différents).

### 3.5 Chiffrement

`seal(K, nonce, aad, clair)` et `open(K, nonce, aad, chiffré)` sont
XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03 [S13]) : nonce de 24 octets,
étiquette de 16 octets ajoutée au chiffré. Tout nonce est tiré au hasard
(192 bits : aucune collision à craindre au rythme d'un coffre) ; chaque
`seal` tire le sien, y compris quand on rescelle le même clair.

## 4. Primitives et crates : état d'audit vérifié

Vérifié le 2026-12-11 à partir des sources publiques citées ; « aucun audit
connu » veut dire : rien trouvé dans le dépôt, la documentation de la crate,
ses tickets ni la base RustSec.

| Primitive | Norme | Crate | Version épinglée | Audit | Avis RustSec |
|---|---|---|---|---|---|
| XChaCha20-Poly1305 | RFC 8439 + draft-irtf-cfrg-xchacha-03 | `chacha20poly1305` (RustCrypto) | `=0.11.0` (publiée le 2026-06-28) | **NCC Group, rapport public du 2020-02-26**, sur la série 0.3 — voir ci-dessous | aucun pour `chacha20poly1305` ; `chacha20` : RUSTSEC-2019-0029 (débordement du compteur, 2019, versions anciennes) |
| HKDF-SHA-512 | RFC 5869 | `hkdf` (RustCrypto) | `=0.13.0` | aucun audit connu | aucun |
| SHA-256, SHA-512 | FIPS 180-4 | `sha2` (RustCrypto) | `=0.11.3` | aucun audit connu | aucun |
| Argon2id v0x13 | RFC 9106 | `argon2` (RustCrypto) | `=0.6.0` (publiée le 2026-08-27) | **jamais audité** | aucun ; `blake2` (employée par `argon2`) : RUSTSEC-2019-0019 (HMAC-BLAKE2, 2019, versions anciennes, chemin non employé) |
| effacement | — | `zeroize` (RustCrypto) | `=1.9.2` | aucun audit connu | aucun |
| temps constant | — | `subtle` (dalek) | `=2.6.1` | aucun audit propre connu | — |

Détail :

- **`chacha20poly1305`** — la documentation de la crate dit : « *This crate
  has received one security audit by NCC Group, with no significant
  findings* », audit financé par MobileCoin [S14] ; le rapport public de NCC
  Group est daté du 2020-02-26 (*Public Report – RustCrypto AES-GCM and
  ChaCha20Poly1305 Implementation Review*), et le journal de la crate note
  l'ajout de cette mention en 0.3.2 (2020-02-26). L'audit porte donc sur la
  **série 0.3** ; la crate est en 0.11 et a été remaniée depuis (nouvelles
  versions d'`aead`, de `chacha20`, de `poly1305`). **Que XChaCha20 ait été
  dans le périmètre n'est pas vérifié** : le rapport lui-même n'a pas pu être
  relu (archive inaccessible le 2026-12-11). Conclusion honnête : audité
  autrefois, pas dans la version employée.
- **`argon2`** — un mainteneur de RustCrypto répond le 2026-10-18, à une
  demande d'audit : « *I don't think `argon2` has ever been audited* » ; il
  ajoute que l'avertissement habituel manque par erreur au README [S15].
- **`hkdf`** — aucun audit connu ; ticket ouvert [S16] : `expand_multi_info`
  laisse sur la pile une copie du dernier bloc de sortie, et la crate n'a pas
  d'option `zeroize` (0.12.4 et 0.13.0). Obsidienne n'appelle que `expand`
  sur des sorties de 32 octets. **Mesuré à O.1 (Q9)** : après une
  dérivation par la crate nue, cinq copies de la clé dérivée restent dans la
  pile morte ; après `hkdf_sha512` d'Onyx, aucune
  (`effacement::pile_morte_apres_hkdf` ici ; Onyx 0.7.0 mesure en outre
  l'IKM et le PRK, et toutes ses opérations, en profil de test comme
  optimisé).
- **`zeroize`** — aucun audit trouvé (recherche « audit » dans les tickets de
  `RustCrypto/utils` : aucun résultat) ; écritures volatiles et barrières
  d'optimisation en assembleur en ligne, selon sa documentation.
- **`subtle`** — se dit « *best-effort* » : les canaux auxiliaires dépendent
  du matériel et du compilateur.

**Compensations**, exigées à O.1 :

1. Vecteurs officiels : RFC 9106 §5.3 (Argon2id), RFC 5869 annexe A (cas en
   SHA-256, rejoués pour valider l'appel de la crate) et vecteurs HKDF-SHA-512
   produits par une implantation indépendante, RFC 8439 §2.8.2 (AEAD) et
   draft-irtf-cfrg-xchacha-03 §A.3 (XChaCha20-Poly1305).
2. Vérification croisée figée **par vecteurs** : `tests/vecteurs/` produits
   une fois, **hors du dépôt**, par des implantations indépendantes — l'outil
   `argon2` de la référence C (phc-winner-argon2 20190702) pour Argon2id aux
   paramètres d'Obsidienne, la bibliothèque Python `cryptography` 50.0.2
   (OpenSSL 4.1.0) pour HKDF-SHA-512 et ChaCha20-Poly1305, Python 3.14.10 ;
   pour XChaCha20, HChaCha20 recalculé par le générateur à partir du
   brouillon et validé d'abord contre son annexe A.3.1. Ces outils ne sont
   ni compilés ni appelés par le projet (D28) : les tests Rust relisent leurs
   sorties versées.
3. Surface étroite : chaque crate n'est appelée que depuis un module
   d'`onyx-crypto` (dépôt Onyx, à la révision de `onyx.rev`) ; la changer ne
   touche que ce module.
4. Versions figées par `Cargo.lock`, options par défaut retirées, liste dans
   `docs/dependencies.md` au commit qui introduit chaque crate.

## 5. Fichiers

Le coffre est un dossier (le domaine Ardoise du coffre) :

```
head                    en-tête, VK enveloppée, catalogue chiffré
head.new                écriture en cours (absent hors d'une écriture)
e/<id>-<version>        une entrée : 32 chiffres hexadécimaux minuscules, « - », 16 chiffres hexadécimaux
```

Un fichier d'entrée n'est jamais réécrit. Le nom ne fait pas foi : le
décodeur compare l'en-tête du fichier à l'enregistrement du catalogue.

### 5.1 `head`

| Position | Taille | Champ | Règle (refus) |
|---|---|---|---|
| 0 | 8 | magique `"OBSIDIEN"` | `BadMagic` |
| 8 | 2 | version = 1 | `UnsupportedVersion` |
| 10 | 2 | drapeaux : bit 0 `REINFORCED`, bit 1 `RECOVERY` | autre bit → `UnknownFlags` ; `RECOVERY` sans `REINFORCED` → `FlagConflict` |
| 12 | 4 | réservé = 0 | `Reserved` |
| 16 | 16 | `vault_uuid` (aléatoire) | tout à zéro → `Reserved` |
| 32 | 8 | `generation` ≥ 1 | `BadGeneration` |
| 40 | 4 | `kdf_m_kib` | §2.3, ou 0 si non renforcé → `KdfParams` |
| 44 | 4 | `kdf_t` | idem |
| 48 | 4 | `kdf_p` | idem |
| 52 | 12 | réservé = 0 | `Reserved` |
| 64 | 16 | `kdf_salt` | non nul si renforcé, nul sinon → `KdfParams` |
| 80 | 24 | `vk_nonce` | — |
| 104 | 48 | `vk_sealed` = `seal(VWK, vk_nonce, "OBSVKWRP" ‖ W, VK)` | `Authentication` |
| 152 | 24 | `rec_nonce` | nul si `RECOVERY` est absent → `Reserved` |
| 176 | 48 | `rec_sealed` = `seal(RWK, rec_nonce, "OBSRECOV" ‖ W, VK)` | nul si `RECOVERY` est absent → `Reserved` ; sinon `Authentication` |
| 224 | 24 | `cat_nonce` | — |
| 248 | 4 | `cat_len` | `cat_len − 16` multiple de 256, ≥ 256, ≤ `MAX_CATALOGUE_PLAIN` → `BadLength` |
| 252 | `cat_len` | `cat_sealed` = `seal(K_cat, cat_nonce, head[0..252], catalogue)` | `Authentication` |

`W = head[0..32] ‖ head[40..80]` : l'en-tête en clair **sans la génération**.
Les enveloppes de VK ne changent donc pas d'une écriture à l'autre : `vaultd`
les recopie telles quelles (il ne garde ni la phrase ni la clé de
récupération) ; seul le catalogue, dont les données associées couvrent tout ce
qui le précède, génération comprise, est rescellé à chaque écriture.

Taille exacte : `252 + cat_len` (`Truncated`, `TrailingBytes`). L'ordre des
vérifications est fixé : magique, version, longueur minimale, champs en
clair, paramètres, **puis** seulement Argon2id et `open` — un en-tête mal
formé ne coûte jamais d'Argon2id (V18).

### 5.1.1 Clé de récupération du coffre renforcé (facultative)

Décidée le 2026-12-11 (Q11). Un coffre renforcé peut porter une seconde
enveloppe de VK, ouverte par une **clé de récupération** `RK` : 32 octets
aléatoires tirés par `vaultd` à l'activation, montrés une fois (base 32 de
Crockford, 13 groupes de 4 caractères), jamais rangés.

```
RWK = HKDF_O(vault_uuid, [VSK, RK], "obsidienne.recovery.v1", [])
```

`RK` n'est **jamais dérivable** de la phrase ni de VSK (tirée au hasard) ; la
récupération exige aussi VSK (la session) : une clé de récupération volée seule
n'ouvre rien. Sans `RECOVERY`, l'emplacement est nul et toute ouverture par
récupération est refusée (`NoRecovery`). Ouvrir par récupération rend VK ;
choisir une nouvelle phrase réenveloppe VK (O.2).

### 5.2 Clair remplissé

Le clair du catalogue, d'une entrée ou d'un export est :

```
LE32(n) ‖ corps[n] ‖ zéros
```

de longueur totale `max(256, ⌈(4 + n) / 256⌉ × 256)` exactement ; tout octet
de remplissage non nul, ou une longueur totale différente, est refusé
(`BadPadding`). Un seul remplissage possible par corps : la longueur est
canonique.

### 5.3 Catalogue (corps)

```
réglages [8]       : LE32(inactivité en secondes, 60 à 86 400) ‖ LE32(drapeaux : bit 0 PRESSE_PAPIERS)
LE32(count)        : ≤ MAX_ENTRIES
enregistrement[count], entry_id strictement croissants
```

Enregistrement :

| Taille | Champ | Règle |
|---|---|---|
| 16 | `entry_id` (aléatoire) | non nul ; strictement croissant dans le catalogue (`Order`) |
| 8 | `version` ≥ 1 | `BadVersion` |
| 32 | `digest` = SHA-256 du fichier d'entrée entier | `DigestMismatch` à l'ouverture de l'entrée |
| 24 | `ek_nonce` | — |
| 48 | `ek_sealed` = `seal(K_wrap, ek_nonce, "OBSEKWRP" ‖ vault_uuid ‖ entry_id ‖ LE64(version), EK)` | `Authentication` |
| 1 | `kind` : 1 identifiant, 2 note ; 3 clé SSH et 4 clé d'accès **réservés** | autre → `UnknownKind` ; 3, 4 → `Reserved` |
| 1 | drapeaux = 0 | `UnknownFlags` |
| 2 | réservé = 0 | `Reserved` |
| 8 | `created` (secondes UTC depuis 1970) | — |
| 8 | `modified` ≥ `created` | `BadTime` |
| 4 | `meta_len` | borné par le reste |
| `meta_len` | métadonnées : sections `LE16(tag) ‖ LE16(len) ‖ valeur` | ci-dessous |

Métadonnées :

| Étiquette | Valeur | Règle |
|---|---|---|
| 0x0001 titre | texte, 1 à `MAX_TITLE` o | **obligatoire** (`Missing`) |
| 0x0002 identifiant | texte, 1 à `MAX_USERNAME` o | facultatif |
| 0x0003 liens | `LE16(n)`, n de 1 à `MAX_LINKS`, puis `n` fois `type u8 ‖ len u8 ‖ octets` ; type 1 application, 2 origine web ; triés par (type, octets), sans doublon | `BadLink`, `BadOrigin`, `Order` |
| 0x0004 étiquettes | `u8(n)`, n de 1 à `MAX_TAGS`, puis `n` fois `len u8 ‖ texte` (1 à `MAX_TAG` o) ; triées par octets, sans doublon | `BadText`, `Order` |

Une section facultative absente vaut « vide » ; présente, elle n'est jamais
vide (un seul encodage du vide : l'absence).

### 5.4 Fichier d'entrée `e/<id>-<version>`

| Position | Taille | Champ | Règle |
|---|---|---|---|
| 0 | 8 | magique `"OBSENTRY"` | `BadMagic` |
| 8 | 2 | version du format = 1 | `UnsupportedVersion` |
| 10 | 2 | drapeaux = 0 | `UnknownFlags` |
| 12 | 4 | réservé = 0 | `Reserved` |
| 16 | 16 | `vault_uuid` | égal à celui de `head` → sinon `WrongVault` |
| 32 | 16 | `entry_id` | égal à l'enregistrement → `WrongEntry` |
| 48 | 8 | `version` | égale à l'enregistrement → `WrongEntry` |
| 56 | 24 | `body_nonce` | — |
| 80 | 4 | `body_len` | `body_len − 16` multiple de 256, ≥ 256, ≤ `MAX_ENTRY_PLAIN` → `BadLength` |
| 84 | `body_len` | `seal(EK, body_nonce, fichier[0..84], corps)` | `Authentication` |

Ordre : l'empreinte SHA-256 du fichier entier est comparée à `digest`
(temps constant) **avant** tout déchiffrement.

Corps de l'entrée : sections `LE16(tag) ‖ LE32(len) ‖ valeur`, croissantes :

| Étiquette | Valeur | Règle |
|---|---|---|
| 0x0001 mot de passe | octets UTF-8, 1 à `MAX_PASSWORD` | — |
| 0x0002 notes | texte (sauts de ligne `U+000A` permis), 1 à `MAX_NOTES` | — |
| 0x0003 TOTP | `algo u8` (1 SHA-1, 2 SHA-256, 3 SHA-512) ‖ `chiffres u8` (6 à 8) ‖ `LE16(période, 15 à 300 s)` ‖ `len u8` ‖ graine (1 à `MAX_TOTP_SECRET`) | `BadTotp` ; calcul des codes à O.3 |
| 0x0004 champs | `u8(n)`, n de 1 à `MAX_FIELDS`, puis `n` fois `nom (len u8 ‖ texte) ‖ masqué u8 (0, 1) ‖ valeur (LE16(len) ‖ octets UTF-8)` ; noms triés, sans doublon | `BadField`, `Order` |
| 0x0005 clé SSH, 0x0006 clé d'accès | **réservées** | `Reserved` |

Cohérence avec `kind` : une note (2) porte des notes et ni mot de passe ni
TOTP (`KindMismatch`).

## 6. Export (esquisse, figée à O.2)

Un export est **un** fichier, indépendant de la session :

| Position | Taille | Champ |
|---|---|---|
| 0 | 8 | magique `"OBSEXPRT"` |
| 8 | 2 | version = 1 |
| 10 | 2 | drapeaux = 0 |
| 12 | 4 | réservé = 0 |
| 16 | 16 | `export_uuid` (aléatoire) |
| 32 | 12 | `kdf_m_kib`, `kdf_t`, `kdf_p` (§2.3, toujours présents) |
| 44 | 4 | réservé = 0 |
| 48 | 16 | `kdf_salt` |
| 64 | 24 | `nonce` |
| 88 | 4 | `sealed_len` (même règle que `cat_len`, plafond 64 Mio) |
| 92 | `sealed_len` | `seal(K_exp, nonce, fichier[0..92], clair remplissé)` |

```
K_exp = HKDF_O(export_uuid, [Argon2id(phrase, kdf_salt, m, t, p, 32)], "obsidienne.export.v1", [])
```

Corps : réglages, `LE32(count)`, puis pour chaque entrée, dans l'ordre des
`entry_id`, l'enregistrement du catalogue **sans** `version`, `digest`,
`ek_nonce`, `ek_sealed`, suivi du corps de l'entrée (`LE32(len) ‖ corps`). Un
import tire de nouvelles clés et de nouveaux identifiants d'entrée.

## 7. Anti-retour arrière

Enregistrement de 48 octets confié à `accountd` (exigence X2) :

```
LE64(generation) ‖ SHA-256(head)[32] ‖ réservé[8] = 0
```

| État rangé | `head` lu | Résultat |
|---|---|---|
| aucun | génération 1 | accepté, rangé |
| aucun | génération > 1 | `CounterMissing` (restaurer une sauvegarde est une action explicite, réauthentifiée, qui range le nouvel état) |
| `(g, d)` | génération < `g` | `Rollback` |
| `(g, d)` | génération = `g`, empreinte ≠ `d` | `Forked` |
| `(g, d)` | génération = `g`, empreinte = `d` | accepté |
| `(g, d)` | génération > `g` | accepté, rangé (une coupure entre l'écriture de `head` et celle d'`accountd`) |

Une entrée ancienne glissée sous un `head` récent est arrêtée par
l'empreinte de l'enregistrement (`DigestMismatch`).

À l'ouverture, `head` est comparé à l'état rangé **avant** tout calcul de
clé, mais le nouvel état n'est rangé qu'**après** l'ouverture par la clé :
qui écrit dans le dossier ne peut pas avancer le compteur avec un `head`
forgé. À la création, un compteur qui garde déjà un état est un refus
(`StaleCounter`) : le coffre neuf, de génération 1, serait pris pour un
retour arrière ; remettre le compteur à vide est une action explicite
d'`accountd`.

## 8. Écriture

1. Écrire chaque nouveau fichier d'entrée.
2. Écrire `head.new` complet (génération + 1, enveloppes de VK recopiées, catalogue
   rescellé sous un nouveau nonce), puis synchroniser le tout (une seule
   synchronisation couvre le fichier d'entrée et `head.new`).
3. `rename(head.new, head)` remplaçant (atomique dans Ardoise), puis
   synchroniser le renommage.
4. Ranger `(génération, empreinte)` chez `accountd`.
5. Effacer les fichiers d'entrée qu'aucun enregistrement ne cite plus.

Une coupure avant 3 laisse l'ancienne génération (et des fichiers orphelins,
effacés à l'ouverture suivante) ; après 3, la nouvelle.

La synchronisation de l'étape 3 précède l'étape 4 (ajout de 0.2.4, trouvé en
écrivant le moteur) : si le compteur était rangé avant que le renommage soit
durable, une panne rendrait l'ancien `head` sous un compteur en avance, et
le coffre se refuserait lui-même (`Rollback`). Dans l'autre sens, un `head`
en avance sur le compteur est accepté et rattrapé (§7). Un `head.new` trouvé
au début d'une écriture est le reste d'une écriture coupée : il est effacé.
La création suit les étapes 2 à 4, avec la génération 1.

Tout est préparé et vérifié en mémoire avant l'étape 1 (un catalogue que le
format refuserait n'écrit rien). Un échec avant le renommage laisse
l'ancienne génération ; un fichier d'entrée ou un `head.new` restés d'une
écriture coupée, que personne ne cite, sont remplacés par l'écriture
suivante du même nom. Après le renommage, le moteur adopte la nouvelle
génération, et un échec se dit autrement (`Unsettled`) : synchronisation du
renommage refusée (`NotDurable` : le compteur n'est pas avancé et l'ancien
fichier d'entrée n'est pas effacé, car une panne peut encore rendre le
`head` qui le cite), ou compteur injoignable (`CounterBehind`). L'étape 5
est faite au mieux : son échec n'est pas une erreur, l'ouverture suivante
ramasse le reste. L'ouverture, une fois le coffre authentifié, efface
`head.new` et tout fichier d'entrée que le catalogue ne cite pas ; elle
n'examine pas plus de 2 × `MAX_ENTRIES` + 2 noms (au-delà, le dossier est
laissé tel quel et le coffre s'ouvre), et un effacement refusé ne le ferme
pas. Modifier une entrée lui donne toujours une **nouvelle**
clé d'entrée et la version suivante ; un fichier d'entrée n'est jamais
réécrit.

## 9. Vecteurs de test

**Ces vecteurs ne sont pas des octets stables.** Ils suivent le format tant
qu'il n'est pas figé (voir l'en-tête de ce document) : la révision 0.13.0
d'Onyx (sel de HKDF encadré) a changé toutes les clés dérivées, et
`coffres.txt`, `hkdf.txt` et `coffres-lus.txt` ont été réengendrés en
0.2.11. Les octets d'un coffre ne se recalculent plus : identifiants, sels,
clés et nonces sortent du générateur d'Onyx, qui ne rejoue pas ; les coffres
committés sont **relus** (par Obsidienne et par le lecteur indépendant), et
non réécrits à l'identique. Toute la
cryptographie d'Obsidienne passe par un seul module,
`obsidienne_format::crypto`, seul à nommer Onyx.

Produits à O.1 dans `tests/vecteurs/` (fichiers texte, blocs `clé = valeur`,
hexadécimal), **marqués comme vecteurs de test** : aucune clé ni aucun mot de
passe réel, des valeurs de démonstration tirées d'un générateur à graine fixe.
Les vecteurs officiels des primitives (RFC 8439, RFC 5869 A.1 à A.3,
RFC 9106 §5.3, brouillon XChaCha A.3.1) sont dans les tests de
`onyx-crypto`, dans le dépôt d'Onyx, qui garde aussi sa copie de
`argon2id.txt` (les deux dépôts recoupent les mêmes valeurs) et ses propres
cas de HKDF encadrée.

| Fichier | Contenu | Produit par | Relu par |
|---|---|---|---|
| `argon2id.txt` | quatre cas aux paramètres d'Obsidienne (64 Mio, t = 3, p = 1 et 4 ; 64 Mio, t = 4, p = 2, phrase accentuée ; 256 Mio, t = 3, p = 4, le défaut) | référence C `argon2` 20190702, recoupée par OpenSSL 4.1.0, hors du dépôt | Obsidienne (`vecteurs::argon2id_comme_la_reference_c`) |
| `hkdf.txt` | huit dérivations de la hiérarchie (VWK ordinaire, renforcée, avec récupération ; RWK ; K_cat ; K_wrap ; K_exp ; sel vide), par morceaux d'IKM et de contexte | OpenSSL 4.1.0 (`cryptography` 50.0.2), l'encadrement d'Onyx écrit en Python d'après sa conception, hors du dépôt ; réengendré en 0.2.2 | Obsidienne, par `hkdf_sha512` puis par chaque fonction de `keys` (`vecteurs::hkdf_comme_openssl`) |
| `coffres.txt` | les trois coffres de test (ordinaire, renforcé, renforcé avec récupération), `head` et entrées octet par octet, avec VSK, phrase, RK et VK attendue | `obsidienne-vecteurs` | Obsidienne les rouvre : clé de coffre attendue, même contenu qu'un coffre de test neuf (`vecteurs::coffres_de_test_figes`) |
| `coffres-lus.txt` | ce qu'un lecteur écrit d'après cette spécification seule a dérivé de `coffres.txt` : VWK, VK, K_cat, K_wrap, chaque EK, chaque clair | lecteur indépendant en Python (HChaCha20 recalculé, OpenSSL pour le reste), hors du dépôt | Obsidienne retrouve chaque valeur dans le même ordre (`vecteurs::coffres_lus_par_un_lecteur_independant`) |
