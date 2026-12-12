# Obsidienne

Obsidienne est le **coffre de mots de passe du système d'exploitation
Silex** : un service, `vaultd`, qui garde les mots de passe, les notes
sécurisées, les codes TOTP et plus tard les clés SSH de chaque utilisateur, et
qui **ne les donne jamais à lire** à une application.

L'obsidienne est un verre volcanique noir et opaque, au tranchant le plus
fin : on y voit son reflet, jamais à travers. Une application qui s'adresse au
coffre voit sa demande aboutir ; elle ne voit jamais le coffre.

**État : 0.2.12 — jalon O.1 clos, jalon O.2 (moteur du coffre) en cours :
tâches 1 à 8 et 10, stockage et compteur simulés, création, verrouillage et
ouverture d'un coffre, entrées (créer, modifier, révéler, lier et supprimer
sur ticket), écriture atomique prouvée par coupure à chaque opération,
correspondance exacte entre une entrée et un demandeur, remise d'un secret
sur ticket de consentement, verrouillage (à la demande et par inactivité)
qui efface les clés, réglages changés sur ticket ; restent le coffre
renforcé, le générateur de mots de passe, l'export et l'outil hôte ; la
cryptographie vient d'Onyx
0.13.0, dont Obsidienne ne compile que les familles qu'elle emploie.** Ce dépôt contient la conception (modèle de menace, architecture,
cryptographie), la spécification du format du coffre, les questions ouvertes,
le plan des jalons, et le premier code : `obsidienne-format` (le format v1 :
hiérarchie de clés, en-tête, clé de récupération facultative, catalogue,
entrées, remplissage, anti-retour arrière, décodage strict). Les primitives
viennent d'[**Onyx**](https://github.com/silex-forge/onyx), la couche
cryptographique commune de Silex, écrite ici pour le coffre puis extraite
dans son propre dépôt avec son historique : primitives épinglées derrière une
interface sûre (nonce à usage unique par construction, séparation de domaine
obligatoire, clés qui s'effacent), prise à une révision git exacte, écrite
dans [`onyx.rev`](onyx.rev) et recoupée par `./check.sh`, avec ses seules
fonctionnalités `password`, `kdf`, `aead`, `random` et `hash`, et nommée par
un seul module (`obsidienne_format::crypto`). Six heures de
fuzzing (plus de sept milliards de cas) sans un défaut, aucun mutant
survivant hors deux équivalents, Miri vert. Rien ne s'installe encore sur
Silex : le moteur du coffre est le jalon O.2, dont `obsidienne-core` porte
pour l'instant le stockage typé et borné (`Store`, `MemStore` qui simule
coupures et pannes), le compteur anti-retour (`Counter`, `MemCounter`) et
l'automate du coffre (`vault` : créer un coffre vide, le verrouiller, le
rouvrir ; une mauvaise clé, un retour arrière ou une bifurcation sont
refusés et le coffre reste verrouillé, intact) et ses entrées (`entries` :
chaque modification écrit une nouvelle version sous une clé neuve ; révéler
et supprimer exigent un ticket de réauthentification à usage unique, lié à
l'action et à l'entrée, `ticket`).

## Pourquoi c'est différent

La plupart des gestionnaires de mots de passe sont des applications parmi
d'autres : quand le coffre est ouvert, tout programme de la session peut, d'une
façon ou d'une autre, le lire — GNOME Keyring l'assume par écrit. Silex a ce
qui manquait pour faire mieux : des applications **confinées** à l'identité
**infalsifiable**, un compositeur qui sait qui a le focus, et un **chemin de
confiance** que seule la couche système peut dessiner. Obsidienne s'en sert :

- **Aucune application ne lit le coffre.** Elle demande un *remplissage* ;
  l'utilisateur choisit l'entrée dans une fenêtre du système ; seul le secret
  choisi part, **une fois**, et seulement vers l'application (ou le site) à
  laquelle il est lié. Une application piégée ne peut ni parcourir le coffre,
  ni obtenir le mot de passe d'une autre.
- **Liaison exacte** à l'identité de l'application ou à l'origine du site
  (`https://exemple.org`, pas « quelque chose qui ressemble ») : le faux site
  n'obtient rien.
- **Rien en clair, pas même les adresses** : titres, sites, identifiants,
  étiquettes et dates sont chiffrés ; les noms de fichiers sont des nombres
  aléatoires ; les longueurs sont arrondies. (Les coffres volés de LastPass en
  2022 avaient leurs adresses en clair.)
- **Une clé par entrée** : une entrée n'est déchiffrée que le temps de la
  remettre, puis effacée de la mémoire.
- **Ouvert avec la session, fermé avec l'écran** : un seul mot de passe à
  retenir ; la clé du coffre est effacée dès que l'écran se verrouille.
  Révéler, copier ou exporter redemande le mot de passe, tapé sur le chemin de
  confiance. Pour qui veut deux secrets : un « coffre renforcé » à phrase
  distincte.
- **Presse-papiers coupé par défaut** pour les secrets ; capture d'écran
  impossible sur les fenêtres du coffre.
- **Anti-retour arrière** : rendre une ancienne copie du coffre (un mot de
  passe révoqué, une entrée supprimée) est détecté.
- **Aucun serveur, aucun réseau** : rien à voler à distance.
- **Cryptographie connue, jamais maison** : XChaCha20-Poly1305, HKDF-SHA-512,
  Argon2id, SHA-256, par les crates RustCrypto enveloppées par Onyx, dans des
  bibliothèques `no_std` sans `unsafe`. L'état d'audit réel de chacune est écrit
  ([format, §4](docs/design/format.md#4-primitives-et-crates--état-daudit-vérifié)).

> **Écart assumé : primitives RustCrypto non auditées à ce jour**, sauf
> `chacha20poly1305`, auditée par NCC Group en 2020 sur une version
> ancienne (0.3, la version employée est la 0.11). `argon2`, `hkdf`, `sha2`,
> `zeroize` et `subtle` n'ont aucun audit connu. Elles sont épinglées à une
> version exacte, validées par les vecteurs officiels et recoupées, par
> vecteurs versés au dépôt, contre la référence C d'Argon2 et contre OpenSSL
> (engendrés une fois hors du dépôt). **Un audit
> est exigé avant toute version 1.0.** Écrire soi-même ces primitives serait
> pire.

**Rust seulement, pas de C** (décidé par l'utilisateur le 2026-12-11) : aucune
dépendance C, aucune liaison FFI, aucune crate `*-sys`, ni `cc` ni `bindgen`,
y compris pour les tests et l'outillage ; `./check.sh` refuse tout arbre de
dépendances qui en contient.

## Place dans Silex

Silex est un système d'exploitation écrit en Rust, à micro-noyau à
capacités, pour x86_64 et UEFI, découpé en projets à noms de pierres, tous
publics sous <https://github.com/silex-forge> :

| Projet | Rôle |
|---|---|
| **Silex** | le système (<https://github.com/silex-forge/silex>) : services, comptes et sessions, pilotes, terminal, bureau, réseau |
| **Basalte** | le noyau : mémoire, ordonnancement, messages, capacités |
| **Galet** | le chargeur de démarrage |
| **Jaspe** | la boîte à outils graphique |
| **Pyrite** | le compilateur Rust et la bibliothèque standard |
| **Géode** | le répertoire d'applications |
| **Ardoise** | le système de fichiers |
| **Obsidienne** | le coffre de mots de passe |
| **Onyx** | la couche cryptographique commune (<https://github.com/silex-forge/onyx>) |

Obsidienne s'appuie sur les comptes et sessions de Silex (`accountd`, qui
remet la clé du coffre à l'ouverture de session), sur le chiffrement par
utilisateur d'Ardoise (le coffre est chiffré deux fois), sur le compositeur et
Jaspe (fenêtres de la couche système), et sur l'identité des applications
donnée par Géode. Ce qu'Obsidienne attend de chacun, avec le jalon, est dans
la [conception, section 12](docs/design/conception.md#12-interfaces-attendues-des-autres-projets).

## Feuille de route

0.1.0 est la conception ; le jalon O.N livre 0.(N+1).0. O.1 à O.3 se font
entièrement sur l'hôte.

| Jalon | Version | Contenu | Attend |
|---|---|---|---|
| [O.1](docs/plans/o1-format-crypto.md) | 0.2.0 | format v1 et cryptographie, vecteurs officiels, fuzzing — **clos** | — |
| [O.2](docs/plans/o2-moteur.md) | 0.3.0 | moteur : entrées, clés par entrée, verrouillage, générateur, export et import | O.1 |
| [O.3](docs/plans/o3-imports-totp.md) | 0.4.0 | imports KeePass (KDBX 4), Bitwarden, CSV ; TOTP | O.2 |
| [O.4](docs/plans/o4-silex-texte.md) | 0.5.0 | `vaultd` et la commande `vault` sur Silex, en texte | Silex 3.8, 3.9 |
| [O.5](docs/plans/o5-bureau.md) | 0.6.0 | remplissage au bureau, `vault-ui` | Silex 6.5, Jaspe, Géode |
| [O.6](docs/plans/o6-agent-ssh.md) | 0.7.0 | agent SSH | Silex 7.7 |
| [O.7](docs/plans/o7-materiel.md) | 0.8.0 | TPM, clé matérielle | matériel réel |
| plus tard | — | clés d'accès (passkeys) | un navigateur sur Silex |

Découpage et règles communes : [docs/plans/00-decoupage-et-regles.md](docs/plans/00-decoupage-et-regles.md).

## Documentation

- [Conception](docs/design/conception.md) : modèle de menace en tête (chaque
  attaque avec sa défense et le test qui la prouvera), architecture,
  cryptographie, décisions D1 à D27 avec leur raison, les alternatives écartées
  et le coût d'une erreur.
- [Format du coffre](docs/design/format.md) : spécification à l'octet,
  versionnée, canonique, authentifiée, résistante au retour arrière ; état
  d'audit vérifié des primitives et des crates.
- [Questions ouvertes](docs/design/questions-ouvertes.md), chacune avec sa
  recommandation.
- [Plans des jalons](docs/plans/00-decoupage-et-regles.md).
- [Dépendances à l'exécution](docs/dependencies.md) : versions épinglées,
  licences, état d'audit.
- [Journal des versions](CHANGELOG.md).

## Vérifier

```sh
./check.sh            # tout : documents, révision et fonctionnalités d'Onyx, fmt, clippy, tests, effacement en release, doc, no_std, aucun C, essai de la porte, fuzzing court, Miri
./check.sh --no-miri  # sans Miri, pour itérer vite
scripts/mutations.sh target/mutants -f crates/obsidienne-core/src/vault.rs  # mutations, relues par scripts/verifier-mutations.py
```

La porte ne conclut que sur ce qu'elle a vu, et `scripts/essai-porte.sh`
(lancé par `check.sh`) le prouve sur des cas fabriqués : un test que Miri n'a
pas exécuté est compté **à part**, jamais comme vert ; le contrôle « aucun
C » échoue si `cargo tree` échoue ou ne rend rien, et il examine aussi les
crates **locales** (un `build.rs` du dépôt qui lancerait un compilateur C
est refusé) ; un mutant n'est **tué** que s'il a été construit puis refusé
par les tests (un échec de construction est « non viable », compté à part),
et rien n'est conclu si l'arbre non muté échoue.

**Limites écrites.**

- Le contrôle « aucun C » est un **garde-fou, pas une garantie**. Il lit les
  noms des crates de l'arbre et la présence de scripts de construction
  (liste blanche par nom et version) ; il ne lit pas le code. Une relecture
  d'Onyx a prouvé quatre contournements d'un contrôle de cette famille : une
  dépendance git qui porte le nom et la version d'une crate en liste
  blanche, une macro procédurale venue de git, un bloc étranger dont l'ABI
  passe par une `macro_rules!`, un `extern` ou un attribut `link` écrits de
  façon détournée. L'arbre réel d'Obsidienne n'a qu'une dépendance git,
  Onyx, à une révision exacte, et ses bibliothèques interdisent `unsafe`
  (`forbid(unsafe_code)`), sans lequel aucun bloc étranger ne s'appelle.
- L'effacement de la pile après Argon2id vaut pour les profils de ce dépôt,
  où les dépendances sont compilées en `opt-level = 3` même en `dev`
  (`[profile.dev.package."*"]`). Sans optimisation, Onyx 0.13.0 laisse une
  copie de la clé dérivée plus bas que la zone de pile qu'il réécrit
  (48 Kio) : le test `pile_morte_apres_argon2id` la trouve alors, et il est
  joué en `dev` et en `release` par `check.sh`. Qui change ces profils perd
  cette propriété tant qu'Onyx n'est pas corrigé.
- Chaque opération cryptographique d'Onyx réécrit 48 Kio de pile : c'est à
  compter dans la pile de tout fil qui emploie le coffre.

La chaîne stable vient de `rust-toolchain.toml` (1.96.0) ; Miri tourne sur
une chaîne nocturne figée (`nightly-2026-12-06`). La construction est
reproductible : `Cargo.lock` versionné, toute commande Cargo en `--locked`,
Onyx à une révision exacte.

### Mettre à jour la révision d'Onyx

1. Écrire le SHA complet du commit d'Onyx voulu dans `onyx.rev`, et le même
   dans la ligne `onyx-crypto` de `Cargo.toml` (`rev = "…"`, suivi de
   `default-features = false, features = [...]`).
2. `cargo update -p onyx-crypto`, pour que `Cargo.lock` le suive.
3. `./check.sh` : l'étape « révision d'Onyx » refuse tout désaccord entre
   les trois ; les vecteurs et les coffres de test doivent passer inchangés.
   Si Onyx change ses octets (comme en 0.4.0 et en 0.13.0), réengendrer `coffres.txt`
   (`cargo run -p obsidienne-fuzz --bin obsidienne-vecteurs`) puis
   `hkdf.txt` et `coffres-lus.txt` par le lecteur indépendant, hors du
   dépôt, et le dire dans le journal des versions.
4. Nouvelle entrée du CHANGELOG qui dit pourquoi.

## Licence

Double licence, au choix : [MIT](LICENSE-MIT) ou
[Apache-2.0](LICENSE-APACHE). Voir aussi [`NOTICE`](NOTICE).
