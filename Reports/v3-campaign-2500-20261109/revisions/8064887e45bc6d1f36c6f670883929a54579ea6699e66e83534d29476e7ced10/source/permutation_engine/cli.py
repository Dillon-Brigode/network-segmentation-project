from __future__ import annotations

import argparse
import json
from pathlib import Path

from .engine import GenerationResult, PermutationEngine
from .mutation import Mutation
from .rules import RULES


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m permutation_engine",
        description="generate and apply semantic network configuration mutations",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    rules = subparsers.add_parser("rules", help="list available mutation rules")
    rules.set_defaults(handler=_rules)

    generate = subparsers.add_parser(
        "generate",
        help="generate a mutation manifest from a valid configuration directory",
    )
    generate.add_argument("config_dir", type=Path)
    generate.add_argument("-o", "--output", type=Path, required=True)
    generate.add_argument(
        "--rule",
        action="append",
        dest="rules",
        help="generate only this rule; may be supplied more than once",
    )
    generate.add_argument(
        "--max-per-rule",
        type=int,
        default=None,
        help="limit accepted mutations from each selected rule",
    )
    generate.set_defaults(handler=_generate)

    apply = subparsers.add_parser(
        "apply",
        help="apply one mutation from a manifest and write a runnable config directory",
    )
    apply.add_argument("config_dir", type=Path)
    apply.add_argument("manifest", type=Path)
    apply.add_argument("mutation_id")
    apply.add_argument("-o", "--output", type=Path, required=True)
    apply.set_defaults(handler=_apply)

    show = subparsers.add_parser(
        "show",
        help="print one mutation from a manifest",
    )
    show.add_argument("manifest", type=Path)
    show.add_argument("mutation_id")
    show.set_defaults(handler=_show)

    return parser


def _rules(args: argparse.Namespace) -> int:
    for rule in RULES:
        print(f"{rule.name}\t{rule.category}\t{rule.summary}")
    return 0


def _generate(args: argparse.Namespace) -> int:
    if args.max_per_rule is not None and args.max_per_rule <= 0:
        raise SystemExit("--max-per-rule must be greater than zero")
    engine = PermutationEngine.from_directory(args.config_dir)
    result = engine.generate(args.rules, args.max_per_rule)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    result.write(args.output)
    print(f"baseline_hash={result.baseline_hash}")
    print(f"mutations={len(result.mutations)}")
    print(f"rejected_candidates={result.rejected_candidates}")
    print(f"output={args.output}")
    return 0


def _apply(args: argparse.Namespace) -> int:
    if args.output.resolve() == args.config_dir.resolve():
        raise SystemExit("output directory must not be the baseline config directory")
    engine = PermutationEngine.from_directory(args.config_dir)
    manifest = GenerationResult.load(args.manifest)
    mutation = manifest.find(args.mutation_id)
    mutated = engine.apply(mutation)
    mutated.write(args.output)
    (args.output / "mutation.json").write_text(
        json.dumps(mutation.to_dict(), indent=2) + "\n"
    )
    print(f"mutation={mutation.id}")
    print(f"rule={mutation.rule}")
    print(f"output={args.output}")
    return 0


def _show(args: argparse.Namespace) -> int:
    manifest = GenerationResult.load(args.manifest)
    mutation: Mutation = manifest.find(args.mutation_id)
    print(json.dumps(mutation.to_dict(), indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    return args.handler(args)
