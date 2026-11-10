"""Difference two verification reports cell by cell.

The baseline report and a mutated case share the same frozen plan, so each
observer/destination/port cell exists in both. The diff lists cells whose
outcome, local control, or verdict changed, plus cells present in only one
report, and summarizes verdict transitions. It is a description of what the
scanner observed differently; attributing the change to the mutation needs
the expected-effect label.

    python3 -m verifier diff BASELINE_REPORT CASE_REPORT [-o diff.json]
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
from typing import Any

FIELDS = ("outcome", "local_service_observed", "verdict")


def _index(report: dict[str, Any]) -> dict[tuple[str, str, int], dict[str, Any]]:
    return {(row["source"], row["destination"], row["port"]): row for row in report.get("records", [])}


def diff_reports(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Return changed, added, and removed cells between two verifier reports."""
    first, second = _index(before), _index(after)
    changed, transitions = [], Counter()
    for key in sorted(first.keys() & second.keys()):
        old, new = first[key], second[key]
        if any(old.get(name) != new.get(name) for name in FIELDS):
            changed.append({"source": key[0], "destination": key[1], "port": key[2],
                            "expected": new.get("expected"),
                            "before": {name: old.get(name) for name in FIELDS},
                            "after": {name: new.get(name) for name in FIELDS}})
            transitions[f"{old.get('verdict')} -> {new.get('verdict')}"] += 1
    added = [second[key] for key in sorted(second.keys() - first.keys())]
    removed = [first[key] for key in sorted(first.keys() - second.keys())]
    return {"format_version": 1,
            "baseline_hash": {"before": before.get("baseline_hash"), "after": after.get("baseline_hash")},
            "same_baseline": before.get("baseline_hash") == after.get("baseline_hash"),
            "mutation_id": after.get("mutation_id"),
            "cells": {"before": len(first), "after": len(second), "changed": len(changed),
                      "added": len(added), "removed": len(removed)},
            "verdict_transitions": dict(sorted(transitions.items())),
            "changed": changed, "added": added, "removed": removed,
            "errors": {"before": before.get("errors", []), "after": after.get("errors", [])}}


def _read(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict) or not isinstance(value.get("records"), list):
        raise ValueError(f"{path} is not a verifier report")
    return value


def format_text(diff: dict[str, Any]) -> str:
    lines = [f"cells before={diff['cells']['before']} after={diff['cells']['after']} "
             f"changed={diff['cells']['changed']} added={diff['cells']['added']} removed={diff['cells']['removed']}"]
    if not diff["same_baseline"]:
        lines.append("WARNING: the reports describe different baselines")
    for transition, count in diff["verdict_transitions"].items():
        lines.append(f"  {count:4} {transition}")
    for cell in diff["changed"]:
        lines.append(f"  {cell['source']} -> {cell['destination']}:{cell['port']} ({cell['expected']}): "
                     f"{cell['before']['outcome']}/{cell['before']['verdict']} => "
                     f"{cell['after']['outcome']}/{cell['after']['verdict']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="verifier diff", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("before", type=Path, help="baseline verification report.json")
    parser.add_argument("after", type=Path, help="case verification report.json")
    parser.add_argument("-o", "--output", type=Path, help="write the diff JSON here (must not exist)")
    args = parser.parse_args(argv)
    try:
        diff = diff_reports(_read(args.before), _read(args.after))
        if args.output is not None:
            if args.output.exists():
                raise ValueError(f"refusing to overwrite {args.output}")
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(diff, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        print(format_text(diff))
        return 1 if diff["cells"]["changed"] or diff["cells"]["added"] or diff["cells"]["removed"] else 0
    except (ValueError, OSError) as exc:
        print(f"verifier diff: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
