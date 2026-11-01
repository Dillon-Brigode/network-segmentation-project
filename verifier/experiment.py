"""Verify a saved scanner run: python -m verifier.experiment RUN_DIR -o OUTPUT."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from permutation_engine import ConfigBundle

from .compare import compare
from .results import VerificationReport


def _read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def run_experiment(run_directory: str | Path, *, intent_directory: str | Path | None = None,
                   mutation_id: str | None = None) -> VerificationReport:
    """Analyze scanner artifacts, including partial runs. No live network is started."""
    directory = Path(run_directory)
    plan = _read_json(directory / "plan.json")
    artifacts = {}
    missing = []
    for name in ("inventory", "segmentation"):
        path = directory / f"{name}.json"
        if path.is_file():
            artifacts[name] = _read_json(path)
        else:
            artifacts[name] = []
            missing.append(f"Missing scanner artifact: {path.name}")
    intent = ConfigBundle.load(intent_directory) if intent_directory is not None else None
    # Metrics can outlive an interrupted scan before final worker annotations.
    metrics_path = directory / "metrics.json"
    warnings = _read_json(metrics_path).get("warnings", []) if metrics_path.is_file() else []
    if not isinstance(warnings, list) or any(not isinstance(item, str) or not item for item in warnings):
        raise ValueError("Measurement warnings must be a list of nonempty strings")
    failure_path = directory / "failure.json"
    failure = _read_json(failure_path) if failure_path.is_file() else None
    if warnings or (failure and failure.get("measurement_interference")):
        for workers in artifacts.values():
            for worker in workers:
                for row in worker["observations"]:
                    if row["outcome"] != "connected":
                        row["measurement_interference"] = True
    report = compare(plan, artifacts["inventory"], artifacts["segmentation"],
                     intent=intent, mutation_id=mutation_id)
    report.errors.extend(missing)
    report.errors.extend(item for item in warnings if item not in report.errors)
    if failure is not None:
        report.errors.append(f"Scanner failure: {json.dumps(failure, sort_keys=True)}")
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_directory", type=Path, help="contains plan.json, inventory.json, segmentation.json")
    parser.add_argument("-o", "--output", type=Path, required=True, help="new or empty report directory")
    parser.add_argument("--intent", type=Path, help="preserved original configuration; validate baseline hash and policy")
    parser.add_argument("--mutation-id", help="optional mutation label for this scan")
    args = parser.parse_args(argv)
    try:
        report = run_experiment(args.run_directory, intent_directory=args.intent,
                                mutation_id=args.mutation_id)
        report.write(args.output)
        print(json.dumps(report.metrics, sort_keys=True))
        print(f"Report: {args.output / 'report.json'}")
        # Incomplete runs must never return success, even with no scored violations.
        if report.errors or report.metrics["inconclusive"] or not report.metrics["total"]:
            return 2
        return 1 if report.metrics["violations"] else 0
    except (ValueError, OSError) as exc:
        print(f"verifier: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
