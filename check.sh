#!/usr/bin/env bash
# Porte de qualité d'Obsidienne. Elle vérifie ce qui existe : en 0.1.0, les
# documents seulement (liens et ancres, versions, journal, aucun chemin de
# machine ni adresse électronique). Les étapes Cargo (format, lints, tests,
# documentation, construction sans `std`, fuzzing court, Miri) arrivent avec
# le premier code, au jalon O.1.
# Usage : ./check.sh
set -euo pipefail

cd "$(dirname "$0")"

step() { printf '\n== %s\n' "$*"; }

step "documents, versions, contenus interdits (scripts/verifier-docs.py)"
python3 -I scripts/verifier-docs.py

step "check.sh : tout est vert"
