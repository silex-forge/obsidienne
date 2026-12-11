# Jalon O.1 — Format v1 et cryptographie du coffre, sur l’hôte (0.2.0, clos)

Conception : D9 à D16, D24, D25 de la [conception](../design/conception.md) ;
spécification : [format](../design/format.md) (tout).

## Ce qu'il prouve

Qu'un coffre (en-tête, catalogue, entrées) se scelle et s'ouvre exactement
comme le format le dit, qu'**aucun octet changé, déplacé ou ancien n'est
accepté**, qu'une entrée hostile ne fait ni paniquer, ni allouer, ni calculer
sans borne, et que les primitives employées rendent les valeurs des vecteurs
officiels et d'implantations indépendantes — sur l'hôte, sans `unsafe` dans
Obsidienne.

## Livrables

- Espace de travail Cargo à la racine (chaîne 1.96.0 de `rust-toolchain.toml`,
  lints de l'espace de travail, cible `x86_64-unknown-none`) ; `./check.sh`
  étendu aux étapes Cargo et Miri ; `.github/workflows/ci.yml` (deux travaux :
  vérifications, Miri).
- `crates/onyx-crypto` (`no_std` + `alloc`, future Onyx, conception D29) :
  modules `secret`, `rng`, `aead`, `kdf`, `argon`, `digest`.
- `crates/obsidienne-format` (`no_std` + `alloc`) : modules `error`, `limits`,
  `budget`, `reader`, `writer`, `text`, `pad`, `keys`, `head`, `catalogue`,
  `entry`, `rollback`.
- `crates/obsidienne-fuzz` (hôte, `std`, non publiée) : générateur à graine
  fixe, allocateur de test qui compte, binaire `obsidienne-fuzz` (cibles),
  binaire `obsidienne-vecteurs` (imprime les valeurs à recouper) ; tests
  `vecteurs`, `attaques`, `bornes_allocation`, `proprietes`, `effacement`.
- `tests/vecteurs/` : `argon2id.txt`, `hkdf.txt`, `coffres.txt` et le script
  `coffres-lus.txt`, engendrés une fois hors du dépôt (D28 : aucun code C
  compilé ni appelé par le projet).
- `docs/dependencies.md` : `chacha20poly1305`, `hkdf`, `sha2`, `argon2`,
  `zeroize`, `subtle` et leurs dépendances transitives, avec l'état d'audit du
  format §4.

## Signatures (indicatives, figées par les tests)

```rust
// onyx-crypto
pub struct Key32(/* [u8; 32], effacée à la libération, ni Clone ni Debug lisible */);
impl Key32 {
    pub fn from_bytes(bytes: [u8; 32]) -> Self;
    pub fn random(rng: &mut dyn RandomSource) -> Result<Self, CryptoError>;
    pub fn expose(&self) -> &[u8; 32];
}
pub struct SecretBytes(/* Vec<u8> effacé à la libération */);
pub trait RandomSource { fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError>; }

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub struct Nonce(/* 24 octets d'aléa, ni Copy ni Clone */);
impl Nonce {
    pub fn random(rng: &mut dyn RandomSource) -> Result<Self, CryptoError>;
    pub fn bytes(&self) -> &[u8; NONCE_LEN];
}
pub fn seal(key: &Key32, nonce: Nonce, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>, CryptoError>;
pub fn open(key: &Key32, nonce: &[u8; NONCE_LEN], aad: &[u8], sealed: &[u8]) -> Result<SecretBytes, CryptoError>;

pub struct Domain(/* &'static [u8] non vide */);
impl Domain { pub const fn new(label: &'static [u8]) -> Self; }
// info = étiquette du domaine ‖ context (au plus 7 morceaux)
pub fn hkdf_sha512(domain: &Domain, salt: &[u8], ikm: &[&[u8]], context: &[&[u8]]) -> Result<Key32, CryptoError>;
pub struct KdfParams { /* m_kib, t, p validés */ }
impl KdfParams {
    pub const DEFAULT: KdfParams;                 // 256 Mio, t = 3, p = 4
    pub fn new(m_kib: u32, t: u32, p: u32) -> Result<Self, CryptoError>; // bornes d'Onyx = format §2.3
}
pub fn argon2id(params: &KdfParams, passphrase: &[u8], salt: &[u8; 16]) -> Result<Key32, CryptoError>;
pub fn sha256(data: &[u8]) -> [u8; 32];
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool;

// obsidienne-format
pub mod keys {   // domaines obsidienne.*.v1 (format §3)
    pub fn vwk(vsk: &Key32, vault_uuid: &[u8; 16], flags: u16, reinforced: Option<&Key32>) -> Result<Key32, CryptoError>;
    pub struct VaultKeys { pub catalogue: Key32, pub wrap: Key32 }
    pub fn derive(vk: &Key32, vault_uuid: &[u8; 16]) -> Result<VaultKeys, CryptoError>;
}
pub enum FormatError { BadMagic, UnsupportedVersion, UnknownFlags, Reserved, BadGeneration,
    KdfParams, BadLength, Truncated, TrailingBytes, Authentication, BadPadding, UnknownSection,
    Order, Missing, BadText, BadLink, BadOrigin, BadVersion, UnknownKind, BadTime, TooMany,
    TooLong, DigestMismatch, WrongVault, WrongEntry, BadTotp, BadField, KindMismatch, Budget,
    Rollback, Forked, CounterMissing, Crypto(CryptoError) }

pub struct HeadHeader { pub vault_uuid: [u8; 16], pub generation: u64, pub reinforced: Option<(KdfParams, [u8; 16])> }
pub fn read_header(head: &[u8]) -> Result<HeadHeader, FormatError>;          // aucune cryptographie
pub struct OpenedHead { pub header: HeadHeader, pub keys: VaultKeys, pub vk: Key32, pub catalogue: Catalogue }
pub fn open_head(head: &[u8], vsk: &Key32, passphrase: Option<&[u8]>) -> Result<OpenedHead, FormatError>;
pub fn seal_head(header: &HeadHeader, vk: &Key32, vsk: &Key32, passphrase: Option<&[u8]>,
                 catalogue: &Catalogue, rng: &mut dyn RandomSource) -> Result<Vec<u8>, FormatError>;

pub struct Catalogue { pub settings: Settings, pub records: Vec<Record> }   // records triés par id
pub fn decode_catalogue(plain: &[u8], budget: &mut Budget) -> Result<Catalogue, FormatError>;
pub fn encode_catalogue(catalogue: &Catalogue) -> Result<Vec<u8>, FormatError>;

pub struct EntryBody { pub password: Option<SecretBytes>, pub notes: Option<SecretBytes>,
                       pub totp: Option<Totp>, pub fields: Vec<Field> }
pub fn seal_entry(vault_uuid: &[u8; 16], id: &EntryId, version: u64, ek: &Key32,
                  body: &EntryBody, rng: &mut dyn RandomSource) -> Result<Vec<u8>, FormatError>;
pub fn open_entry(file: &[u8], vault_uuid: &[u8; 16], record: &Record, wrap: &Key32,
                  budget: &mut Budget) -> Result<EntryBody, FormatError>;
pub fn wrap_entry_key(wrap: &Key32, vault_uuid: &[u8; 16], id: &EntryId, version: u64, ek: &Key32,
                      rng: &mut dyn RandomSource) -> Result<([u8; NONCE_LEN], [u8; 48]), FormatError>;
pub fn unwrap_entry_key(wrap: &Key32, vault_uuid: &[u8; 16], record: &Record) -> Result<Key32, FormatError>;

pub struct RollbackRecord([u8; 48]);
pub fn check_rollback(stored: Option<&RollbackRecord>, head: &[u8]) -> Result<RollbackRecord, FormatError>;
```

## Tâches (TDD)

1. **Espace de travail et porte** — test : `cargo test` vide passe,
   `./check.sh` ajoute fmt, clippy, doc, `no_std`, Miri ; un `unwrap()` dans
   une bibliothèque fait échouer clippy (test de la porte à la main, consigné).
2. **AEAD** — tests d'abord : RFC 8439 §2.8.2 par l'appel ChaCha20-Poly1305
   de la crate ; draft-irtf-cfrg-xchacha-03 §A.3 pour `seal`/`open` ;
   refus : un octet changé du chiffré, de l'étiquette, du nonce ou des données
   associées → `Authentication` ; chiffré plus court que l'étiquette →
   `Authentication` sans panique.
3. **HKDF-SHA-512** — RFC 5869 A.1 à A.3 rejoués en SHA-256 (même crate, pour
   valider l'appel), vecteurs SHA-512 de `tests/vecteurs/hkdf.txt` produits
   par `cryptography` ; `ikm` et `info` en morceaux égaux à la concaténation.
4. **Argon2id** — RFC 9106 §5.3 (avec secret et données associées) ; vecteurs
   aux paramètres d'Obsidienne de la référence C ; `KdfParams::new` aux bornes
   et bornes + 1 (`KdfParams`) ; sous Miri, seuls les petits vecteurs.
5. **Types secrets** — test `secret_efface_a_la_liberation` : un allocateur
   de test garde les blocs libérés et vérifie qu'ils sont à zéro après `drop`
   de `Key32` (dans une `Box`) et de `SecretBytes` ; `Debug` n'imprime pas le
   contenu ; mesure de Q9 (copie de pile après `hkdf_sha512`) consignée :
   test hors Miri qui cherche la clé dérivée dans la pile morte, sans puis
   avec le nettoyage de pile (`scrub_stack`) que les dérivations appellent.
6. **Hiérarchie** — `vwk` et `derive` contre `hkdf.txt` ; drapeau
   `REINFORCED` changé → autre VWK ; `reinforced` absent ≠ présent.
7. **Lecteur et écrivain canoniques** — entiers, sections à étiquettes
   strictement croissantes, longueurs bornées par le reste ; un test par refus
   (`Truncated`, `TrailingBytes`, `Order`, `UnknownSection`, `TooLong`) ;
   `Budget` : une unité par élément visité, `Budget` au-delà de
   `DECODE_BUDGET`.
8. **Textes, identifiants, origines** — table de cas acceptés et refusés du
   format §2.2 (surlong, substitut, contrôles, bidirectionnels, port par
   défaut explicite, majuscules, étiquette de 64 octets, `..`).
9. **Remplissage** — `pad`/`unpad` : longueur canonique, octet de
   remplissage non nul → `BadPadding`, longueur annoncée au-delà du reste.
10. **Catalogue** — encodage et décodage du format §5.3 ; propriété :
    `encode(decode(b)) == b` pour tout `b` accepté, `decode(encode(c)) == c`
    pour tout catalogue généré (graine fixe, 10 000 cas) ; chaque règle
    refusée par sa variante.
11. **En-tête** — `read_header` : chaque champ du format §5.1 refusé à son
    tour ; ordre des vérifications : un en-tête aux paramètres hors bornes
    ne lance jamais Argon2id (compteur d'appels de test) ; `seal_head` /
    `open_head` aller-retour, ordinaire et renforcé ; mauvaise VSK ou mauvaise
    phrase → `Authentication`. **Récupération** (format §5.1.1, Q11) :
    `open_head_recovery` avec la bonne clé rend la même VK ; mauvaise clé →
    `Authentication` ; coffre sans `RECOVERY` → `NoRecovery` ; `RECOVERY` sans
    `REINFORCED` → `FlagConflict` ; emplacement non nul sans le drapeau →
    `Reserved` ; la phrase ne rouvre pas l'enveloppe de récupération ni
    l'inverse (clés distinctes).
12. **Entrées** — `seal_entry` / `open_entry` ; `wrap_entry_key` ; empreinte
    vérifiée avant le déchiffrement ; `WrongVault`, `WrongEntry`,
    `DigestMismatch`, `KindMismatch` ; sections réservées → `Reserved`.
13. **Anti-retour** — table du format §7, une ligne par test.
14. **Vecteurs figés et vérification croisée** — `obsidienne-vecteurs`
    imprime VWK, clés dérivées, en-têtes et entrées des trois coffres de test ;
    un lecteur indépendant, hors du dépôt, les recalcule (HKDF et ChaCha20-Poly1305
    par `cryptography`, HChaCha20 recalculé et validé contre le brouillon,
    SHA-256 par `hashlib`) et verse ce qu’il dérive dans `coffres-lus.txt`, que les tests Rust comparent.
15. **Fuzzing** — cibles `head_header`, `head_open` (clé connue, octets
    mutés), `catalogue_decode`, `entry_open`, `text`, `origin` : jamais de
    panique ; tout accepté se ré-encode à l'identique ; aucune acceptation
    d'un octet changé dans un chiffré.

## Tests d'attaque (`crates/obsidienne-fuzz/tests/attaques.rs`)

- `attaque_v12_retour_arriere`, `attaque_v12_fourche`,
  `attaque_v12_entree_ancienne` (entrée de version 1 sous un catalogue qui
  cite la version 2 : `DigestMismatch` ou `WrongEntry`).
- `attaque_v13_octet_change` : chaque octet de `head` et d'une entrée,
  changé à tour de rôle → refus, jamais une acceptation.
- `attaque_v15_*` : tronqué à chaque octet ; longueurs extrêmes ; sections en
  double ; texte invalide.
- `attaque_v16_entree_echangee` (le fichier de l'entrée A sous
  l'enregistrement de B), `attaque_v16_cle_deplacee` (`ek_sealed` de A dans
  B), `attaque_v16_autre_coffre`.
- `attaque_v17_corps_substitue`.
- `attaque_v18_parametres_argon2` (m = 4 Gio annoncé : refus avant calcul).
- `vecteurs_aucun_clair` : aucune des chaînes des coffres de test (titres,
  origines, identifiants, mots de passe de démonstration) ne paraît dans les
  octets écrits.
- `bornes_allocation` : longueurs annoncées de 4 Gio dans un fichier de 200
  octets → refus sans allocation au-delà de la taille du fichier (allocateur
  qui compte).

## Critère de fin

Porte de qualité verte, Miri compris ; une heure de fuzzing par cible sans
plantage, nombres de cas consignés ici ; `cargo mutants` sur
`obsidienne-format` et `onyx-crypto` sans survivant (ou chaque
survivant justifié ici) ; vérification croisée par vecteurs verte ; mesures
consignées : Argon2id à 64 et 256 Mio sur l'hôte (durée, crête mémoire),
ouverture d'un coffre de 1 000 entrées sans Argon2id.

## Résultat (0.2.0, 2026-12-11)

Jalon **clos**. Chaque critère de fin, avec sa preuve :

- **Porte de qualité verte, Miri compris** : `./check.sh` complet ; intégration continue verte sur chaque version (0.1.1 à 0.1.4, puis 0.2.0). Miri : 39 tests interprétés, un processus par test ; le plus lent prend 350 s sur l'hôte partagé.
- **Une heure de fuzzing par cible, sans plantage ni violation de propriété.** Binaire figé au commit `3443f7f` (0.1.1) ; graine de base `0x6f6273696469656e` ; campagnes reprenables, par tranches. Le décodage n'a pas changé depuis 0.1.1 : 0.1.2 n'ajoute que des tests et un littéral de même valeur, et 0.1.4 change l'interface d'Onyx, avec un format octet pour octet identique (mêmes coffres de test). Le fuzzing court de `check.sh` rejoue les six cibles sur chaque version.

| Cible | Cas | Durée |
|---|---|---|
| `head_header` | 27 600 000 | 3 612 s |
| `head_open` | 24 300 000 | 3 612 s |
| `catalogue_decode` | 89 500 000 | 3 611 s |
| `entry_open` | 64 000 000 | 3 602 s |
| `text` | 4 296 000 000 | 3 600 s |
| `origin` | 2 550 000 000 | 3 601 s |

- **`cargo mutants`.** Premier passage : 410 mutants, 290 tués, 73 non viables, 47 survivants. Tous les survivants sont tués par des tests en 0.1.2. Second passage : 394 mutants, 320 tués, 72 non viables, 2 survivants. Ces deux survivants sont justifiés : ce sont des mutants équivalents. Troisième passage, après Onyx (0.1.4), sur les fichiers touchés (`aead`, `kdf`, `keys`, `entry`, `head`) : 170 mutants, 122 tués, 46 non viables, les deux mêmes survivants.
  - `head.rs`, `HeadHeader::flags` et `parse` : `|` remplacé par `^` entre `FLAG_REINFORCED` et `FLAG_RECOVERY`.
  - Ces deux bits sont disjoints, donc les deux opérateurs donnent la même valeur.
- **Vérification croisée par vecteurs verte** (D28, aucun C appelé). Un lecteur indépendant, écrit d’après la spécification seule et lancé une fois hors du dépôt, a ouvert les trois coffres de test. Obsidienne retrouve chacune de ses dérivations (`coffres-lus.txt`), ainsi que les vecteurs HKDF d’OpenSSL et Argon2id de la référence C.
- **Mesures**, en `--release` sur l'hôte, avec nice 19 et des cœurs partagés. La crate `argon2` y est mono-fil (sans la fonction `parallel`).

| Opération | Durée | Crête de mémoire |
|---|---|---|
| Argon2id, m = 64 Mio, t = 3, p = 4 | 618 ms | 68 Mo |
| Argon2id, m = 256 Mio, t = 3, p = 4 (défaut) | 2 592 ms | 265 Mo |
| Ouverture d'un coffre ordinaire de 1 000 entrées (`head` de 229 644 octets) | 10,2 ms | 5,3 Mo |
| Ouverture des 1 000 entrées de ce coffre | 27,7 ms | — |

- **Q9 mesuré et fermé.** La crate `hkdf` nue laisse cinq copies de la clé dérivée dans la pile morte ; Obsidienne n'en laisse aucune.

### Écarts au plan

- `xchacha.txt` est devenu `coffres.txt`, qui contient les trois coffres complets.
- Les vecteurs officiels des primitives sont dans les tests d'`onyx-crypto`.
- Vérification croisée par vecteurs versés (D28) au lieu d'un script lancé par `check.sh`.
- `obsidienne-crypto` est devenu `onyx-crypto` (D29). Il apporte un nonce consommé et une séparation de domaine obligatoire ; la hiérarchie de clés est passée dans `obsidienne-format`.
- « Argon2id jamais lancé sur des paramètres hors bornes » est prouvé par la durée du refus (< 50 ms, contre 600 ms pour le plus petit Argon2id permis), et non par un compteur d'appels. Ajouter un compteur aurait demandé une interface de test dans la crate cryptographique.
- Le balayage de pile est réduit à 256 octets sous Miri. Miri ne voit pas de pile morte, et le code exercé est le même.
- Défaut trouvé : rustc 1.96.0 plante en compilant `poly1305` (AVX2) pour `x86_64-unknown-none`. Les moteurs portables sont forcés sur cette cible ([dépendances](../dependencies.md#cible-sans-std)).
- Le réglage par défaut d’Argon2id (256 Mio) prend 2,6 s sur cet hôte chargé. Cela reste acceptable pour un coffre renforcé, ouvert une fois par session. La valeur sera à revoir sur le matériel de Silex (Q15).
