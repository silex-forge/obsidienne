#!/usr/bin/env bash
# Porte de qualité d'Obsidienne : documents, révision d'Onyx, format, lints,
# tests, documentation, construction sans `std`, absence de code C, fuzzing
# court, Miri. Chaque étape vérifie ce qui existe. Construction
# reproductible : Cargo.lock versionné, toute commande Cargo en `--locked`,
# Onyx à la révision exacte de `onyx.rev`.
# Usage : ./check.sh                    (tout)
#         ./check.sh --no-miri          (sans Miri, pour itérer vite)
#         ./check.sh --miri-only [crate] (Miri seul, d'une crate ou de toutes)
# REQUIRE_MIRI=1 : échec si la chaîne de Miri manque (au lieu de sauter).
# Compilation bornée à 2 tâches par défaut (CARGO_BUILD_JOBS pour changer) ;
# Miri, 2 processus à la fois (MIRI_JOBS), chaque test plafonné à
# MIRI_TEST_SECONDS secondes (600 par défaut) ; fuzzing, FUZZ_SECONDS
# secondes par cible (20 par défaut, 0 pour sauter), FUZZ_JOBS cibles à la
# fois (2 par défaut).
# Sur une machine partagée, lancer dans un cgroup à mémoire plafonnée
# (cœurs réservés, sans swap) : un défaut d'allocation tue alors ce seul
# processus. Le fuzzing tourne en plus sous `ulimit -v` (FUZZ_MEMORY_KIB,
# 2 Gio par défaut) et sous un délai (`timeout`).
set -euo pipefail

cd "$(dirname "$0")"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export RUST_TEST_THREADS="${RUST_TEST_THREADS:-2}"

# Chaîne nocturne figée qui porte Miri (la chaîne stable vient de
# `rust-toolchain.toml`).
MIRI_TOOLCHAIN="${MIRI_TOOLCHAIN:-nightly-2026-12-06}"
# Crates passées sous Miri : la bibliothèque du format (le banc de fuzzing ne
# fait qu'appeler son code ; Onyx passe sous Miri dans son propre dépôt).
MIRI_PACKAGES=(obsidienne-format obsidienne-core)

step() { printf '\n== %s\n' "$*"; }
# Miri, fuzzing et fichiers de travail : voir scripts/porte.sh.
# shellcheck source=scripts/porte.sh
source scripts/porte.sh

MODE="${1:-}"
case "$MODE" in
    "" | --no-miri) ;;
    --miri-only)
        if [[ -n "${2:-}" ]]; then MIRI_PACKAGES=("$2"); fi
        ;;
    *) echo "usage : $0 [--no-miri | --miri-only [crate]]" >&2; exit 2 ;;
esac

if [[ "$MODE" != "--miri-only" ]]; then
    step "documents, versions, contenus interdits (scripts/verifier-docs.py)"
    python3 -I scripts/verifier-docs.py

    # Onyx vient de son dépôt à une révision exacte : `onyx.rev`, la ligne
    # `onyx-crypto` de Cargo.toml et la source de Cargo.lock doivent nommer
    # le même commit, en SHA complet.
    step "révision d'Onyx (onyx.rev, Cargo.toml, Cargo.lock)"
    rev="$(tr -d '[:space:]' <onyx.rev)"
    if ! [[ "$rev" =~ ^[0-9a-f]{40}$ ]]; then
        echo "onyx.rev : SHA complet de 40 caractères attendu, lu « $rev »" >&2
        exit 1
    fi
    toml="$(grep -c "^onyx-crypto = { git = \"https://github.com/silex-forge/onyx\", rev = \"$rev\", default-features = false, features = \[" Cargo.toml || true)"
    lock="$(grep -c "^source = \"git+https://github.com/silex-forge/onyx?rev=$rev#$rev\"$" Cargo.lock || true)"
    others="$(grep -c 'silex-forge/onyx' Cargo.lock || true)"
    if [[ "$toml" != 1 || "$lock" != 1 || "$others" != 1 ]]; then
        echo "révision d'Onyx en désaccord : onyx.rev = $rev ; Cargo.toml : $toml ligne(s), Cargo.lock : $lock sur $others" >&2
        exit 1
    fi
    echo "Onyx à $rev"

    # Onyx n'a aucune fonctionnalité par défaut : Obsidienne ne compile que
    # les familles qu'elle emploie. L'ensemble réellement activé dans
    # l'arbre (fonctionnalités unifiées de tout l'espace de travail) doit
    # être exactement celui-ci : ni plus (légèreté), ni moins.
    step "fonctionnalités d'Onyx (exactement aead, hash, kdf, password, random)"
    features="$(cargo tree --locked --workspace -e features -i onyx-crypto --prefix none |
        sed -n 's/^onyx-crypto feature "\([a-z]*\)".*/\1/p' | sort -u | tr '\n' ' ')"
    if [[ "$features" != "aead hash kdf password random " ]]; then
        echo "fonctionnalités d'Onyx activées : « $features », attendu « aead hash kdf password random »" >&2
        exit 1
    fi

    # Onyx derrière un seul module : `obsidienne_format::crypto` est le seul
    # fichier Rust du dépôt qui nomme `onyx_crypto`, et la bibliothèque du
    # format la seule crate qui en dépend.
    step "Onyx derrière un seul module (obsidienne_format::crypto)"
    users="$(grep -rl --include='*.rs' 'onyx_crypto' crates | sort | tr '\n' ' ')"
    manifests="$(grep -l '^onyx-crypto' crates/*/Cargo.toml | tr '\n' ' ')"
    if [[ "$users" != "crates/obsidienne-format/src/crypto.rs " ||
        "$manifests" != "crates/obsidienne-format/Cargo.toml " ]]; then
        echo "Onyx nommé hors de sa façade : sources « $users », manifestes « $manifests »" >&2
        exit 1
    fi

    step "cargo fmt --check"
    cargo fmt --all -- --check

    step "cargo clippy --all-targets -- -D warnings"
    cargo clippy --locked --workspace --all-targets --all-features -- -D warnings

    step "cargo test"
    cargo test --locked --workspace --all-features

    # La pile morte après HKDF et Argon2id, aussi dans le profil livré : ce
    # qu'une primitive y laisse dépend de l'optimisation.
    step "effacement de la pile en release (obsidienne-fuzz, test effacement)"
    cargo test --locked --release --all-features -p obsidienne-fuzz --test effacement

    step "cargo doc (avertissements refusés)"
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps --quiet

    # Dans l'espace de travail, l'outil et le banc de fuzzing tirent `std` :
    # seule une construction pour une cible sans `std` prouve que la
    # bibliothèque, et Onyx avec elle, restent `no_std` + `alloc`.
    step "construction no_std (x86_64-unknown-none)"
    cargo build --locked --quiet -p obsidienne-format -p obsidienne-core --target x86_64-unknown-none

    # Aucun code C (décision du 2026-12-11) : voir scripts/aucun-c.py, et
    # `no_c` dans scripts/porte.sh. La vérification croisée passe par les
    # vecteurs versés dans tests/vecteurs/.
    step "aucun code C, aucun lien natif, scripts de construction en liste blanche"
    no_c

    # La porte elle-même : chaque étape qui compte ses résultats échoue s'il
    # en manque, et aucun fichier de travail suspect n'est relu.
    step "essai de la porte (scripts/essai-porte.sh)"
    bash scripts/essai-porte.sh

    # Fuzzing maison, déterministe : chaque cible tourne FUZZ_SECONDS
    # secondes, FUZZ_JOBS à la fois ; un échec affiche la graine du cas et
    # la commande qui le rejoue.
    if [[ -f crates/obsidienne-fuzz/src/main.rs && "${FUZZ_SECONDS:-20}" != "0" ]]; then
        step "fuzzing : ${FUZZ_SECONDS:-20} s par cible"
        cargo build --locked --release --quiet -p obsidienne-fuzz --bin obsidienne-fuzz
        fuzz_all target/release/obsidienne-fuzz
    fi
fi

if [[ "$MODE" == "--no-miri" ]]; then
    step "Miri sauté (--no-miri)"
elif cargo "+${MIRI_TOOLCHAIN}" miri --version >/dev/null 2>&1; then
    step "cargo +${MIRI_TOOLCHAIN} miri test (un processus par test)"
    miri_all
elif [[ "${REQUIRE_MIRI:-0}" == "1" || "$MODE" == "--miri-only" ]]; then
    echo "Miri absent pour ${MIRI_TOOLCHAIN} alors qu'il est exigé" >&2
    exit 1
else
    step "Miri absent pour ${MIRI_TOOLCHAIN} : étape sautée"
fi

step "check.sh : tout est vert"
