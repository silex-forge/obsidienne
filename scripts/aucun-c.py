#!/usr/bin/env python3
"""Aucun code C dans l'arbre de dépendances (décision du 2026-12-11).

Lit sur l'entrée standard la sortie de
`cargo tree --prefix none --format '{p}'` (hôte et cible sans `std`,
dépendances de développement et de construction comprises) et refuse :

- toute crate `*-sys` ou outil de construction de C (`cc`, `cmake`,
  `bindgen`, `pkg-config`…) ;
- toute crate qui déclare `links` (lien vers une bibliothèque native) ;
- tout script de construction hors liste blanche (`cpufeatures`, relu : il
  n'exécute que `rustc`), **crates locales comprises** : un `build.rs` du
  dépôt peut lancer un compilateur C sans passer par `cc` ;
- une liste vide, ou une crate dont la source ne se retrouve pas : rien
  n'est alors conclu.
"""
import glob
import os
import re
import sys
import tomllib

ALLOWED_BUILD = {"cpufeatures 0.3.2"}
FORBIDDEN = re.compile(r"-sys$|^(cc|cmake|bindgen|pkg-config|libc|vcpkg|openssl|autocfg-c)$")
HOME = os.environ.get("CARGO_HOME", os.path.expanduser("~/.cargo"))


def manifest(name, version, local):
    if local:
        path = os.path.join(local, "Cargo.toml")
        return path if os.path.isfile(path) else None
    for path in glob.glob(f"{HOME}/registry/src/*/{name}-{version}/Cargo.toml"):
        return path
    for path in glob.glob(f"{HOME}/git/checkouts/*/*/**/Cargo.toml", recursive=True):
        with open(path, "rb") as f:
            package = tomllib.load(f).get("package", {})
        if package.get("name") == name and package.get("version") in (version, {"workspace": True}):
            return path
    return None


def main():
    crates = set()
    for line in sys.stdin:
        fields = line.split()
        if len(fields) < 2 or not re.match(r"^v[0-9]", fields[1]):
            continue
        local = next((f[1:-1] for f in fields[2:] if f.startswith("(/") and f.endswith(")")), None)
        crates.add((fields[0], fields[1][1:], local))
    if not crates:
        sys.exit("aucun C : aucune crate listée, rien n'est conclu")
    bad = []
    for name, version, local in sorted(crates, key=lambda c: (c[0], c[1], c[2] or "")):
        label = f"{name} {version}"
        if FORBIDDEN.search(name):
            bad.append(f"{label} : crate de code C ou de liaison native")
            continue
        found = manifest(name, version, local)
        if not found:
            bad.append(f"{label} : source introuvable")
            continue
        with open(found, "rb") as f:
            package = tomllib.load(f).get("package", {})
        root = os.path.dirname(found)
        build = package.get("build", "build.rs" if os.path.exists(f"{root}/build.rs") else False)
        if package.get("links"):
            bad.append(f"{label} : links = {package['links']}")
        if build and (local or label not in ALLOWED_BUILD):
            bad.append(f"{label} : script de construction hors liste blanche")
    if bad:
        sys.exit("aucun C : refus\n" + "\n".join(bad))
    locals_ = sum(1 for c in crates if c[2])
    print(f"aucun C : {len(crates)} crates examinées, dont {locals_} locales")


if __name__ == "__main__":
    main()
