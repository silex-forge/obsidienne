#!/usr/bin/env python3
"""Relit le résultat de `cargo mutants` (mutants.out/outcomes.json) et refuse
de conclure à tort.

Un mutant n'est **tué** que s'il a été construit puis refusé par les tests.
Un échec de construction n'est pas un mutant tué : il est « non viable »,
compté à part. Si la construction ou les tests de l'arbre non muté échouent,
rien n'est conclu. Un survivant ou un délai dépassé fait échouer.

Usage : verifier-mutations.py CHEMIN/outcomes.json
"""
import json
import os
import sys

MAX_BYTES = 64 * 1024 * 1024


def phases(outcome):
    return {p.get("phase"): p.get("process_status") for p in outcome.get("phase_results", [])}


def name(outcome):
    scenario = outcome.get("scenario")
    if isinstance(scenario, dict):
        return scenario.get("Mutant", {}).get("name", "?")
    return str(scenario)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage : verifier-mutations.py CHEMIN/outcomes.json")
    path = sys.argv[1]
    if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > MAX_BYTES:
        sys.exit(f"mutations : {path} n'est pas un fichier ordinaire borné, rien n'est conclu")
    try:
        with open(path, encoding="utf-8") as f:
            outcomes = json.load(f).get("outcomes", [])
    except (OSError, ValueError) as error:
        sys.exit(f"mutations : {path} illisible ({error}), rien n'est conclu")
    baseline = [o for o in outcomes if o.get("scenario") == "Baseline"]
    if len(baseline) != 1 or any(s != "Success" for s in phases(baseline[0]).values()) or set(
        phases(baseline[0])
    ) != {"Build", "Test"}:
        sys.exit("mutations : l'arbre non muté ne se construit pas ou ses tests échouent, rien n'est conclu")
    killed, unviable, bad = 0, 0, []
    for outcome in outcomes:
        if outcome.get("scenario") == "Baseline":
            continue
        summary, seen = outcome.get("summary"), phases(outcome)
        built = seen.get("Build") == "Success"
        if summary == "CaughtMutant":
            if built and isinstance(seen.get("Test"), dict) and "Failure" in seen["Test"]:
                killed += 1
            else:
                bad.append(f"compté tué sans avoir été construit puis refusé par les tests : {name(outcome)}")
        elif summary == "Unviable":
            if built:
                bad.append(f"compté non viable alors qu'il se construit : {name(outcome)}")
            else:
                unviable += 1
        elif summary == "MissedMutant":
            bad.append(f"survivant : {name(outcome)}")
        elif summary == "Timeout":
            bad.append(f"délai dépassé : {name(outcome)}")
        else:
            bad.append(f"résultat inconnu ({summary}) : {name(outcome)}")
    total = killed + unviable + len(bad)
    if total == 0:
        sys.exit("mutations : aucun mutant, rien n'est conclu")
    print(
        f"mutations : {total} mutants, {killed} tués (construits puis refusés par les tests), "
        f"{unviable} non viables (échec de construction, non comptés comme tués), {len(bad)} défauts"
    )
    if bad:
        sys.exit("\n".join(bad))


if __name__ == "__main__":
    main()
