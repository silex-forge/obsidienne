# Dépendances à l'exécution

Obsidienne n'écrit aucune primitive cryptographique (conception D10). Elle
les prend d'Onyx, la couche cryptographique commune de Silex : la crate
`onyx-crypto` du dépôt <https://github.com/silex-forge/onyx>, à la révision
git exacte écrite dans `onyx.rev` (recoupée par `check.sh` avec `Cargo.toml`
et `Cargo.lock`). Onyx et `obsidienne-format` tirent les seules crates
ci-dessous, toutes `#![no_std]`, épinglées à la version exacte (dans le
`Cargo.toml` d'Onyx pour les primitives, dans celui d'Obsidienne pour
`zeroize` et pour les outils de mesure) ; `Cargo.lock` est versionné et
`check.sh` passe en `--locked`. L'état
d'audit de chaque primitive est détaillé dans
[le format, §4](design/format.md#4-primitives-et-crates--état-daudit-vérifié).

## Par Onyx

| Crate | Version | Rôle |
|---|---|---|
| `onyx-crypto` | 0.13.0, révision de `onyx.rev` | enveloppes sûres des primitives ci-dessous |

Onyx (depuis 0.3.0) n'a aucune fonctionnalité par défaut. Obsidienne n'active que
les familles qu'elle emploie : `password` (Argon2id), `kdf` (HKDF-SHA-512),
`aead` (XChaCha20-Poly1305), `random` (source d'aléa) et `hash` (SHA-256 et
comparaison à temps constant, pour l'anti-retour et les empreintes des
entrées). Les signatures Ed25519 (`sign`) ne sont pas compilées. `check.sh`
vérifie que l'ensemble activé dans l'arbre est exactement celui-ci.

## Primitives (directes d'Onyx)

| Crate | Version | Licence | Rôle | Audit publié |
|---|---|---|---|---|
| `chacha20poly1305` | =0.11.0 | MIT OR Apache-2.0 | XChaCha20-Poly1305 | NCC Group, 2020, série 0.3 seulement |
| `argon2` | =0.6.0 | MIT OR Apache-2.0 | Argon2id (coffre renforcé, export) | aucun |
| `hkdf` | =0.13.0 | MIT OR Apache-2.0 | HKDF-SHA-512 | aucun |
| `sha2` | =0.11.3 | MIT OR Apache-2.0 | SHA-256, SHA-512 | aucun |
| `subtle` | =2.6.1 | BSD-3-Clause | comparaison à temps constant | aucun |
| `zeroize` | =1.9.2 | MIT OR Apache-2.0 | effacement de la mémoire | aucun |

Fonctions activées : `argon2` sans ses fonctions par défaut, avec `alloc` et
`zeroize` ; `chacha20poly1305` sans ses fonctions par défaut, avec `zeroize` ;
`zeroize` avec `alloc`.

## Transitives

Toutes du projet RustCrypto, sous MIT OR Apache-2.0 : `aead` 0.6.1,
`base64ct` 1.8.3, `blake2` 0.11.0 (interne à Argon2), `block-buffer` 0.12.2,
`cfg-if` 1.0.5, `chacha20` 0.10.2, `cipher` 0.5.2, `cmov` 0.5.4,
`cpufeatures` 0.3.2, `crypto-common` 0.2.2, `ctutils` 0.4.9, `digest`
0.11.3, `hmac` 0.13.0, `hybrid-array` 0.4.16, `inout` 0.2.6, `poly1305`
0.9.1, `typenum` 1.20.1, `universal-hash` 0.6.1.

## Cible sans `std`

Pour `x86_64-unknown-none` (sans virgule flottante matérielle), rustc 1.96.0
plante (SIGILL dans LLVM) en compilant le moteur AVX2 de `poly1305` ;
`.cargo/config.toml` y force les moteurs portables de `poly1305` et de
`chacha20` (`--cfg poly1305_backend="soft"`, `--cfg chacha20_backend="soft"`).
L'hôte garde les moteurs SIMD, choisis à l'exécution. Cargo ne transmet pas
ces options d'un dépôt à l'autre : Obsidienne les pose elle-même, et Onyx
refuse de se construire sur cette cible sans elles (garde d'Onyx, qui depuis
0.3.0 n'exige que les options des familles activées : Obsidienne, sans
`sign`, n'a pas à poser celle de `curve25519-dalek`). La
cible de Silex aura le même besoin tant que le défaut existe.

## Règles

- Aucune autre dépendance à l'exécution ; les outils de test (banc de
  fuzzing, générateur de vecteurs) n'en tirent pas davantage.
- Changer une version est une décision écrite : nouvelle entrée du
  CHANGELOG, vecteurs officiels et vérification croisée repassés, état
  d'audit relu.
- Un audit de ces crates est exigé avant toute version 1.0 (Q1, écart
  accepté le 2026-12-11).
