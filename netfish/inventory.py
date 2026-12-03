"""Count engine mutations across the existing v3 fixture baselines.

    python3 -B -m netfish.inventory -o Reports/v3-mutation-inventory.json

This enumerates and validates configuration mutations. It starts no networks
and does not claim the fixed-recipe runner can execute every listed candidate.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path

from permutation_engine import PermutationEngine
from permutation_engine.rules import RULES
from .catalog import BASE_CONFIGS, RECIPES
from .fixtures import make_fixture


def inventory():
    configurations = []
    unique_baselines, unique_mutants, represented = set(), set(), set()
    for config in BASE_CONFIGS:
        rows, config_mutants, config_classes = [], set(), set()
        for recipe in RECIPES:
            _, baseline, _, _, _ = make_fixture(config, recipe)
            engine = PermutationEngine(baseline)
            manifest = engine.generate()
            counts = Counter(m.rule for m in manifest.mutations)
            unique_baselines.add(engine.baseline_hash)
            config_classes.update(counts)
            for mutation in manifest.mutations:
                config_mutants.add(engine.apply(mutation).baseline_hash())
            rows.append({"recipe": recipe.id, "baseline_hash": engine.baseline_hash,
                         "generated_mutations": len(manifest.mutations),
                         "recipe_class_candidates": counts[recipe.id],
                         "mutations_by_class": dict(sorted(counts.items())),
                         "rejected_candidates": manifest.rejected_candidates})
        represented.update(config_classes)
        unique_mutants.update(config_mutants)
        configurations.append({"configuration": config, "source": f"networks/{BASE_CONFIGS[config]}",
                               "generated_mutations": sum(r["generated_mutations"] for r in rows),
                               "distinct_mutated_configurations": len(config_mutants),
                               "classes": sorted(config_classes), "fixtures": rows})
    return {"format_version": 1, "kind": "v3_fixture_mutation_inventory",
            "registry_classes": len(RULES), "represented_classes": sorted(represented),
            "generated_mutations": sum(c["generated_mutations"] for c in configurations),
            "distinct_baseline_configurations": len(unique_baselines),
            "distinct_mutated_configurations": len(unique_mutants),
            "fixed_runner_cases": len(BASE_CONFIGS) * len(RECIPES),
            "configurations": configurations,
            "limitations": [
                "Counts enumerate all applicable engine rules on each existing v3 fixture baseline.",
                "Distinct configurations are deduplicated by the complete network/links/policy bundle hash.",
                "The fixed runner selects one mutation per recipe; this inventory does not extend its execution support.",
                "Generated configurations are not live detections or proven observable faults."]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("-o", "--output", type=Path, help="new JSON output file")
    args = parser.parse_args(argv)
    if args.output and args.output.exists():
        parser.error(f"refusing to overwrite {args.output}")
    result = inventory()
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x") as stream:
            stream.write(json.dumps(result, indent=2) + "\n")
    print(f"{result['registry_classes']} registered classes; {len(result['represented_classes'])} represented")
    for config in result["configurations"]:
        print(f"{config['configuration']}: {config['generated_mutations']} generated; "
              f"{config['distinct_mutated_configurations']} distinct configurations")
    print(f"Total: {result['generated_mutations']} generated; "
          f"{result['distinct_mutated_configurations']} distinct configurations")
    print(f"Current fixed runner: {result['fixed_runner_cases']} cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
