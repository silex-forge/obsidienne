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

    step "cargo fmt --check"
    cargo fmt --all -- --check

    step "cargo clippy --all-targets -- -D warnings"
    cargo clippy --locked --workspace --all-targets --all-features -- -D warnings

    step "cargo test"
    cargo test --locked --workspace --all-features

    step "cargo doc (avertissements refusés)"
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps --quiet

    # Dans l'espace de travail, l'outil et le banc de fuzzing tirent `std` :
    # seule une construction pour une cible sans `std` prouve que la
    # bibliothèque, et Onyx avec elle, restent `no_std` + `alloc`.
    step "construction no_std (x86_64-unknown-none)"
    cargo build --locked --quiet -p obsidienne-format -p obsidienne-core --target x86_64-unknown-none

    # Aucun code C (décision du 2026-12-11) : ni crate `*-sys`, ni liaison
    # FFI, ni outil de construction de C (`cc`, `cmake`, `bindgen`,
    # `pkg-config`), dépendances de développement et de construction
    # comprises, pour l'hôte et pour la cible sans `std`. La vérification
    # croisée passe par les vecteurs versés dans tests/vecteurs/.
    step "aucun code C dans l'arbre de dépendances"
    host="$(rustc -vV | sed -n 's/^host: //p')"
    for target in "$host" x86_64-unknown-none; do
        bad="$(cargo tree --locked --workspace --all-features -e all --target "$target" \
            --prefix none --format '{p}' | awk '{print $1}' | sort -u |
            grep -E -- '-sys$|^(cc|cmake|bindgen|pkg-config|libc|vcpkg|openssl|autocfg-c)$' || true)"
        if [[ -n "$bad" ]]; then
            echo "code C ou FFI dans l'arbre pour $target : $bad" >&2
            exit 1
        fi
    done

    # Liste noire complétée par deux contrôles positifs (relecture d'Onyx,
    # M-7) : aucune crate ne déclare `links` (lien vers une bibliothèque
    # native), et seules les crates de la liste blanche, à leur version
    # épinglée, ont un script de construction (`cpufeatures`, relu : il
    # n'exécute que `rustc`). Les crates prises par git (Onyx) sont lues dans
    # leur extraction.
    step "aucun lien natif, scripts de construction en liste blanche"
    for target in "$host" x86_64-unknown-none; do
        cargo tree --locked --workspace --all-features -e all --target "$target" \
            --prefix none --format '{p}'
    done | awk '$2 ~ /^v[0-9]/ && $3 !~ /^\(\// {print $1, substr($2, 2)}' | sort -u |
        python3 -I -c '
import glob, os, sys, tomllib
allowed = {"cpufeatures 0.3.2"}
home = os.environ.get("CARGO_HOME", os.path.expanduser("~/.cargo"))
def manifest(name, version):
    for path in glob.glob(f"{home}/registry/src/*/{name}-{version}/Cargo.toml"):
        return path
    for path in glob.glob(f"{home}/git/checkouts/*/*/**/Cargo.toml", recursive=True):
        package = tomllib.load(open(path, "rb")).get("package", {})
        version_field = package.get("version")
        if package.get("name") == name and version_field in (version, {"workspace": True}):
            return path
    return None
bad = []
for line in sys.stdin:
    name, version = line.split()
    found = manifest(name, version)
    if not found:
        bad.append(f"{name} {version} : source introuvable")
        continue
    package = tomllib.load(open(found, "rb"))["package"]
    root = os.path.dirname(found)
    build = package.get("build", "build.rs" if os.path.exists(f"{root}/build.rs") else False)
    links = package.get("links")
    if links:
        bad.append(f"{name} {version} : links = {links}")
    if build and f"{name} {version}" not in allowed:
        bad.append(f"{name} {version} : script de construction hors liste blanche")
if bad:
    sys.exit("\n".join(bad))
'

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
