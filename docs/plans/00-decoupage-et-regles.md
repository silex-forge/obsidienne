# Découpage en jalons et règles communes

S'appliquent à chaque plan de ce dossier ; un plan ne les répète pas. Les
références **Dn** (décisions), **Vn** (attaques), **Xn** (interfaces attendues)
et **Qn** (questions) sont celles de la [conception](../design/conception.md),
du [format](../design/format.md) et des
[questions ouvertes](../design/questions-ouvertes.md).

## Jalons

0.1.0 est la conception. Le jalon O.N livre la version **0.(N+1).0**. Chaque
commit intermédiaire d'un jalon est une version de correctif (0.(N+1).x),
avec son entrée dans `CHANGELOG.md` et `VERSION` à jour, dans le même commit.

| Jalon | Version | Où | Contenu | Attend | Plan |
|---|---|---|---|---|---|
| O.1 | 0.2.0 | hôte | format v1 et cryptographie : en-tête, catalogue, entrées, anti-retour, vecteurs, fuzzing — **clos** | — | [o1-format-crypto.md](o1-format-crypto.md) |
| O.2 | 0.3.0 | hôte | moteur : entrées, clés par entrée, automate et verrouillage, tickets, générateur, export et import d'Obsidienne, coupures | O.1 | [o2-moteur.md](o2-moteur.md) |
| O.3 | 0.4.0 | hôte | imports étrangers (KDBX 4, Bitwarden, CSV) et TOTP | O.2 | [o3-imports-totp.md](o3-imports-totp.md) |
| O.4 | 0.5.0 | Silex, texte | `vaultd`, `vault-parse`, commande `vault` du shell, réauthentification par la console | Silex 3.8 (comptes), 3.9 (chiffrement par utilisateur), Ardoise | [o4-silex-texte.md](o4-silex-texte.md) |
| O.5 | 0.6.0 | Silex, bureau | `vault-ui`, `silex-proto-fill`, remplissage, surfaces non capturables, presse-papiers sensible | Silex 6.5 et le compositeur, Jaspe, Géode | [o5-bureau.md](o5-bureau.md) |
| O.6 | 0.7.0 | Silex, réseau | agent SSH | Silex 7.7 | [o6-agent-ssh.md](o6-agent-ssh.md) |
| O.7 | 0.8.0 | matériel réel | TPM : compteur monotone, scellement de K_wrap ; clé matérielle | pilote `tpm`, démarrage mesuré (Galet) | [o7-materiel.md](o7-materiel.md) |
| plus tard | — | — | clés d'accès (WebAuthn) | un navigateur ou un client WebAuthn sur Silex | — |

O.1 à O.3 se font **entièrement sur l'hôte** et ne dépendent d'aucun autre
projet. O.4 et suivants attendent les jalons cités ; un jalon de Silex
renuméroté se reporte ici dans le même commit que l'information.

## Méthode

- **TDD** : chaque tâche commence par un test qui échoue (sortie consignée),
  puis le code minimal, puis le nettoyage. Les tâches d'un plan sont écrites
  dans cet ordre.
- Bibliothèques `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`,
  `#![deny(missing_docs)]` ; construites pour `x86_64-unknown-none` à chaque
  vérification ; aucune panique atteignable depuis une entrée (fuzzing,
  `clippy::unwrap_used`, `expect_used`, `panic`, `indexing_slicing`,
  `arithmetic_side_effects` en erreur).
- Code en anglais, commentaires et documentation en français.
- Toute borne est une constante nommée, documentée, testée **à la borne et à
  la borne + 1**.
- Tout refus est une variante d'erreur nommée ; un test d'attaque attend la
  variante exacte.
- **Aucun secret réel** dans le dépôt : seulement des vecteurs de test,
  marqués comme tels dans le fichier qui les porte.

## Porte de qualité (`./check.sh`, depuis la racine)

1. Documents : liens relatifs et ancres valides, `VERSION` égale à la tête du
   `CHANGELOG.md` et à la ligne d'état du README, entrée de `CHANGELOG.md` au
   format `## X.Y.Z — AAAA-MM-JJ · « titre »`, aucun chemin de machine ni
   adresse électronique dans les fichiers suivis.
2. Dès qu'un espace de travail Cargo existe : `cargo fmt --check`,
   `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo doc` sans
   avertissement, construction `no_std`, fuzzing court, Miri (un processus par
   test, comme Géode et Ardoise).
3. Fuzzing maison, déterministe, sur la chaîne stable (crate
   `obsidienne-fuzz`, aucune dépendance tierce) : 20 s par cible à chaque
   commit, **1 h par cible** avant la version mineure du jalon ; un plantage
   affiche sa graine et devient un test de régression avant correction.
4. Mutations (`cargo mutants`) à chaque version mineure sur les crates de
   format, de cryptographie et du moteur : toute mutation survivante est tuée
   par un test ou justifiée par écrit dans le plan.

## Machine partagée

Les cœurs de la machine de développement sont partagés entre plusieurs
chantiers. Toute commande lourde (compilation, tests, Miri, fuzzing,
mutations) passe par l'enveloppe de plafonnement locale (cgroup à mémoire
plafonnée, cœurs attribués, `-j 2`) ; une campagne de mutations ou de fuzzing
ajoute `ulimit -v` et un délai par mutant. Un arrêt sur le plafond de mémoire
(code 137) est un défaut à comprendre — une allocation non bornée —, jamais un
plafond à relever.

## Dépendances tierces

Seules les primitives de [D10](../design/conception.md#d10--primitives-et-leur-état-daudit),
licences permissives, chacune listée dans `docs/dependencies.md` (version,
licence, état d'audit, raison) au commit qui l'introduit. Aucune dépendance
tierce de test, de fuzzing ni de mesure. Cryptographie : jamais écrite dans
Obsidienne.
