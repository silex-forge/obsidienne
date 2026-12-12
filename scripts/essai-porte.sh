#!/usr/bin/env bash
# Essai de la porte de qualité : les fonctions de scripts/porte.sh doivent
# **échouer** quand une étape ne produit pas tous ses résultats, quand une
# écriture est refusée, ou quand un fichier de travail n'est pas un fichier
# ordinaire borné ; et réussir quand tout est vert. Faux `cargo` et faux
# banc de fuzzing écrits sous target/essai-porte, rien d'autre n'est touché.
#
# Écriture refusée simulée par un dossier et un fichier en lecture seule
# (`chmod a-w`). Jamais de lien vers /dev/full, /dev/zero ou /dev/urandom :
# un fichier relu par la porte rendrait des zéros sans fin. Le seul lien
# employé vise /dev/null, qui rend la fin de fichier aussitôt.
#
# Usage : scripts/essai-porte.sh (depuis la racine du dépôt ; check.sh le
# lance, sous le plafond de mémoire de qui l'appelle).
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/porte.sh
source scripts/porte.sh

root="target/essai-porte"
restore() { chmod -R u+w "$root" 2>/dev/null || true; }
trap restore EXIT
restore
rm -rf "$root"
mkdir -p "$root/bin" "$root/crates/fake/src"
: >"$root/crates/fake/src/lib.rs"
failures=0

# expect ok|fail QUOI MOTIF COMMANDE… : la commande doit réussir ou échouer,
# et sa sortie contenir MOTIF (la raison attendue, pas une autre).
expect() {
    local want="$1" what="$2" pattern="$3" rc=0
    shift 3
    "$@" >"$root/out" 2>&1 || rc=$?
    restore
    if [[ "$want" == ok && $rc -ne 0 ]] || [[ "$want" == fail && $rc -eq 0 ]] ||
        { [[ -n "$pattern" ]] && ! grep -qF -- "$pattern" "$root/out"; }; then
        echo "ÉCHEC de l'essai : $what (attendu $want avec « $pattern », code $rc)" >&2
        sed -n 1,20p "$root/out" >&2
        failures=$((failures + 1))
    else
        echo "  $what : $want, comme attendu"
    fi
}

# --- fichiers de travail
printf 'a\n' >"$root/ordinaire"
ln -s /dev/null "$root/lien"
mkfifo "$root/tube"
mkdir "$root/dossier"
truncate -s $((WORK_FILE_MAX + 1)) "$root/gros"
expect ok "fichier ordinaire" "" work_file "$root/ordinaire"
expect fail "lien vers un périphérique" "pas un fichier ordinaire" work_file "$root/lien"
expect fail "tube" "pas un fichier ordinaire" work_file "$root/tube"
expect fail "dossier" "pas un fichier ordinaire" work_file "$root/dossier"
expect fail "fichier trop grand" "octets, plus de" work_file "$root/gros"
expect fail "fichier absent" "pas un fichier ordinaire" work_file "$root/absent"

# --- Miri, par un faux cargo : FAKE dit ce qu'il simule.
cat >"$root/bin/cargo" <<'EOF'
#!/usr/bin/env bash
args=" $* "
work="$MIRI_WORK"
case "$args" in
  *" --no-run "*) exit 0 ;;
  *" --list "*)
    [[ "$FAKE" == list-fails ]] && exit 1
    [[ "$FAKE" == list-empty ]] && exit 0
    printf 'alpha: test\nbeta: test\ngamma: test\n' ;;
  *" --exact "*)
    done="test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out"
    case "$FAKE" in
      refused) chmod a-w "$work" "$work/times"; exit 101 ;;
      one-fails) [[ "$args" == *" beta "* ]] && exit 1 ;;
      lost) [[ "$args" == *" beta "* ]] && chmod a-w "$work/times" ;;
      linked) rm -f "$work/times"; ln -s /dev/null "$work/times" ;;
      one-ignored) [[ "$args" == *" beta "* ]] &&
        done="test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 2 filtered out" ;;
      none-run) [[ "$args" == *" beta "* ]] &&
        done="test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out" ;;
    esac
    echo "$done"
    exit 0 ;;
  *" tree "*)
    here="$(cd "$(dirname "$0")/.." && pwd)"
    case "$FAKE" in
      tree-fails) echo "error: failed to load manifest" >&2; exit 101 ;;
      tree-empty) exit 0 ;;
      tree-ok) echo "fake v0.1.0 ($here/crates/fake)" ;;
      tree-sys) printf 'fake v0.1.0 (%s)\nzstd-sys v2.0.0\n' "$here/crates/fake" ;;
      tree-build) printf 'fake v0.1.0 (%s)\ncfake v0.1.0 (%s)\n' "$here/crates/fake" "$here/crates/cfake" ;;
      tree-links) printf 'fake v0.1.0 (%s)\nlfake v0.1.0 (%s)\n' "$here/crates/fake" "$here/crates/lfake" ;;
      tree-lost) echo "perdue v9.9.9" ;;
    esac
    exit 0 ;;
esac
exit 0
EOF
chmod +x "$root/bin/cargo"
miri_case() {
    (
        export FAKE="$1" MIRI_WORK="$root/miri" PATH="$PWD/$root/bin:$PATH"
        MIRI_TOOLCHAIN=faux MIRI_PACKAGES=(fake) MIRI_JOBS=1
        cd "$root" && export MIRI_WORK=miri && miri_all
    )
}
expect ok "Miri, tout vert" "3 tests verts sur 3" miri_case ok
expect fail "Miri, écritures refusées (disque plein)" "0 tests verts sur 3" miri_case refused
expect fail "Miri, un test échoue" "Échecs sous Miri" miri_case one-fails
expect fail "Miri, un résultat perdu" "1 tests verts sur 3" miri_case lost
expect fail "Miri, fichier de travail remplacé par un lien" "pas un fichier ordinaire" miri_case linked
expect fail "Miri, liste illisible" "illisible ou non écrite" miri_case list-fails
expect fail "Miri, aucun test listé" "aucun test listé" miri_case list-empty
expect ok "Miri, un test ignoré compté à part" "2 tests verts et 1 ignorés (non exécutés) sur 3" miri_case one-ignored
expect fail "Miri, un test ni exécuté ni ignoré" "Échecs sous Miri" miri_case none-run

# --- aucun C : crates locales factices, arbre rendu par le faux cargo.
mkdir -p "$root/crates/cfake/src" "$root/crates/lfake/src"
for c in fake cfake lfake; do
    printf '[package]\nname = "%s"\nversion = "0.1.0"\n' "$c" >"$root/crates/$c/Cargo.toml"
done
echo 'links = "z"' >>"$root/crates/lfake/Cargo.toml"
# Un script de construction qui compile du C sans passer par la crate `cc`.
printf '%s\n' 'fn main() {' \
    '    std::process::Command::new("cc").args(["-c", "src/natif.c"]).status().unwrap();' \
    '}' >"$root/crates/cfake/build.rs"
echo 'int natif(void) { return 1; }' >"$root/crates/cfake/src/natif.c"
no_c_case() { FAKE="$1" PATH="$PWD/$root/bin:$PATH" no_c; }
expect ok "aucun C, arbre propre" "1 crates examinées, dont 1 locales" no_c_case tree-ok
expect fail "aucun C, cargo tree échoue" "cargo tree a échoué" no_c_case tree-fails
expect fail "aucun C, cargo tree ne rend rien" "aucune crate listée" no_c_case tree-empty
expect fail "aucun C, crate -sys" "zstd-sys 2.0.0 : crate de code C" no_c_case tree-sys
expect fail "aucun C, crate locale qui compile du C dans build.rs" "cfake 0.1.0 : script de construction hors liste blanche" no_c_case tree-build
expect fail "aucun C, crate locale qui déclare links" "lfake 0.1.0 : links = z" no_c_case tree-links
expect fail "aucun C, source introuvable" "perdue 9.9.9 : source introuvable" no_c_case tree-lost

# --- mutations : relecture du résultat de cargo mutants.
phase() { printf '{"phase":"%s","process_status":%s}' "$1" "$2"; }
outcomes() {
    local base="$1" caught="$2"
    printf '{"outcomes":[{"scenario":"Baseline","summary":"Success","phase_results":[%s]},' "$base"
    printf '{"scenario":{"Mutant":{"name":"m1"}},"summary":"CaughtMutant","phase_results":[%s]},' "$caught"
    printf '{"scenario":{"Mutant":{"name":"m2"}},"summary":"%s","phase_results":[%s]}]}' "$3" "$4"
}
good_base="$(phase Build '"Success"'),$(phase Test '"Success"')"
killed="$(phase Build '"Success"'),$(phase Test '{"Failure":101}')"
broken="$(phase Build '{"Failure":101}')"
mutations_case() { outcomes "$@" >"$root/outcomes.json" && python3 -I scripts/verifier-mutations.py "$root/outcomes.json"; }
expect ok "mutations, un tué et un non viable" "2 mutants, 1 tués (construits puis refusés par les tests), 1 non viables" \
    mutations_case "$good_base" "$killed" Unviable "$broken"
expect fail "mutations, échec de construction compté comme tué" "compté tué sans avoir été construit" \
    mutations_case "$good_base" "$broken" Unviable "$broken"
expect fail "mutations, arbre non muté qui ne se construit pas" "rien n'est conclu" \
    mutations_case "$broken" "$killed" Unviable "$broken"
expect fail "mutations, un survivant" "survivant : m2" \
    mutations_case "$good_base" "$killed" MissedMutant "$good_base"
expect fail "mutations, un délai dépassé" "délai dépassé : m2" \
    mutations_case "$good_base" "$killed" Timeout "$(phase Build '"Success"')"
expect fail "mutations, résultat absent" "rien n'est conclu" python3 -I scripts/verifier-mutations.py "$root/absent.json"

# --- fuzzing, par un faux banc
cat >"$root/bin/fuzz" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == --list ]]; then
  [[ "$FAKE" == list-fails ]] && exit 1
  [[ "$FAKE" == list-empty ]] && exit 0
  printf 'un\ndeux\ntrois\n'
  exit 0
fi
[[ "$FAKE" == one-fails && "$1" == deux ]] && exit 1
[[ "$FAKE" == first-fails-fast && "$1" == un ]] && exit 1
[[ "$FAKE" == first-fails-fast ]] && sleep 0.3
exit 0
EOF
chmod +x "$root/bin/fuzz"
fuzz_case() { FAKE="$1" FUZZ_SECONDS=1 FUZZ_JOBS=2 fuzz_all "$root/bin/fuzz"; }
expect ok "fuzzing, tout vert" "3 cibles vertes sur 3" fuzz_case ok
expect fail "fuzzing, une cible échoue" "deux a échoué" fuzz_case one-fails
expect fail "fuzzing, une cible échoue avant qu'on l'attende" "un a échoué" fuzz_case first-fails-fast
expect fail "fuzzing, liste illisible" "--list a échoué" fuzz_case list-fails
expect fail "fuzzing, aucune cible listée" "aucune cible listée" fuzz_case list-empty

rm -rf "$root"
if ((failures > 0)); then
    echo "essai de la porte : $failures échecs" >&2
    exit 1
fi
echo "essai de la porte : tout se comporte comme attendu"
