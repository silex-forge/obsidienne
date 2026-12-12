#!/usr/bin/env bash
# Mutations (`cargo mutants`, réglages de .cargo/mutants.toml) puis relecture
# du résultat par scripts/verifier-mutations.py : un échec de construction
# n'est jamais compté comme un mutant tué, un arbre non muté qui échoue ne
# conclut rien, un survivant fait échouer.
#
# Usage : scripts/mutations.sh SORTIE [arguments de cargo mutants…]
#   ex. : scripts/mutations.sh target/mutants -f crates/obsidienne-core/src/vault.rs
# À lancer dans un cgroup à mémoire plafonnée ; chaque mutant tourne en plus
# sous `ulimit -v` (MUTANTS_MEMORY_KIB, 3 Gio par défaut) et sous un délai.
set -euo pipefail
cd "$(dirname "$0")/.."
out="${1:?usage : scripts/mutations.sh SORTIE [arguments de cargo mutants…]}"
shift
rm -rf "$out"
mkdir -p "$out"
ulimit -v "${MUTANTS_MEMORY_KIB:-3145728}"
# Code de sortie de cargo mutants ignoré exprès : c'est la relecture du
# résultat qui conclut, et elle échoue si le résultat manque.
cargo mutants --no-shuffle -j "${MUTANTS_JOBS:-2}" --timeout "${MUTANTS_TIMEOUT:-300}" \
    -o "$out" "$@" >"$out/journal.txt" 2>&1 || true
python3 -I scripts/verifier-mutations.py "$out/mutants.out/outcomes.json"
