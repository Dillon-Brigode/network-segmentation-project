"""Aggregate a saved campaign into per-class and per-testbed detection tables.

Input is a directory written by the v2 batch runner (one configuration, or the
``standard``/``all`` suite root) or by the v3 fixture runner. For v2 batches
every mutation is labeled from the preserved intent and frozen plan, each case
report is matched against its label, and clean baselines become clean
controls. Every rate is published with its denominator; inconclusive and
unobservable cases are shown rather than removed.

    python3 -m verifier campaign BATCH_DIR -o EVALUATION_DIR
"""
from __future__ import annotations

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import statistics
import sys
from typing import Any

from permutation_engine.rules import RULES

from .detection import DETECTION_OUTCOMES, evidence_complete, match_detection
from .labels import SCOPE, TCP_SCOPE_CATEGORIES, label_manifest, load_batch_inputs, plan_cells

FORMAT_VERSION = 1
RULE_CATEGORIES = {rule.name: rule.category for rule in RULES}
TCP_RULES = [rule.name for rule in RULES if rule.category in TCP_SCOPE_CATEGORIES]
PROTOCOL_RULES = [rule.name for rule in RULES if rule.category not in TCP_SCOPE_CATEGORIES]
CASE_FIELDS = (
    "configuration", "case_id", "rule", "category", "source", "batch_status", "observability", "outcome",
    "expected_violations", "matched", "missed", "inconclusive_cells", "unexpected", "evidence_complete",
    "total", "evaluated", "inconclusive", "violations", "security_violations", "availability_violations",
    "elapsed_seconds", "scanner_exit_code", "errors", "notes",
    "implementation_hash",
)
CLASS_FIELDS = (
    "configuration", "rule", "category", "attempted", "evidence_complete", "observable", "observable_complete",
    "detected", "partially_detected", "missed", "inconclusive", "unexpected_findings", "control_loss_only",
    "control_loss_confirmed", "unobservable", "no_effect_confirmed", "evidence_missing", "unsupported",
    "label_errors", "detection_rate", "detection_rate_all_attempts", "elapsed_median_seconds",
)
CLEAN_FIELDS = ("configuration", "runs", "clean_runs", "runs_with_false_alerts", "incomplete_runs",
                "evaluated_probes", "false_alerts", "probe_false_alert_rate")
LIMITATIONS = [
    "Detection means the saved report contains exactly the violation cells predicted for the injected "
    "mutation in the dedicated-observer TCP scope; it is not root-cause attribution.",
    "Expected effects are model predictions from configuration (see label basis); a disagreement between "
    "a label and a live run is evidence to investigate on both sides.",
    "Unobservable mutations produce no planned-cell change and are reported separately; they are neither "
    "detections nor misses.",
    "Elapsed seconds include lab setup, probing, verification, and teardown; they are not time-to-detect.",
    "One clean baseline per batch is an observation of zero false alerts in that run, not a general "
    "false-positive rate; repeat clean controls to estimate one.",
]


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _resolve(root: Path, recorded: str | None, *parts: str) -> Path:
    """Prefer the conventional relative location; saved summaries record absolute VM paths."""
    candidate = root.joinpath(*parts)
    if candidate.exists():
        return candidate
    if recorded:
        path = Path(recorded)
        if path.exists():
            return path
    return candidate


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _case_row(**values: Any) -> dict[str, Any]:
    row = {field: None for field in CASE_FIELDS}
    row.update(values)
    return row


def evaluate_batch(directory: str | Path, summary: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate one v2 configuration batch: label, match, and aggregate."""
    directory = Path(directory)
    summary = summary if summary is not None else _read_json(directory / "summary.json")
    if summary.get("format_version") != 2 or not isinstance(summary.get("cases"), list):
        raise ValueError(f"{directory} is not a v2 batch summary")
    configuration = Path(summary.get("source_directory") or directory.name).name
    baseline, plan, manifest = load_batch_inputs(directory)
    labels = {label.mutation_id: label for label in label_manifest(baseline, plan, manifest.mutations)}
    cases, clean = [], {"configuration": configuration, "runs": 0, "clean_runs": 0, "runs_with_false_alerts": 0,
                        "incomplete_runs": 0, "evaluated_probes": 0, "false_alerts": 0}
    for case in summary["cases"]:
        case_id = case["case_id"]
        report_path = _resolve(directory, case.get("verification_directory"), "cases", case_id, "verification") / "report.json"
        report = _read_json(report_path) if report_path.is_file() else None
        metrics = (report or {}).get("metrics") or case.get("metrics") or {}
        row = _case_row(configuration=configuration, case_id=case_id, rule=case.get("rule"),
                        category=RULE_CATEGORIES.get(case.get("rule")), source="v2",
                        batch_status=case.get("status"), elapsed_seconds=case.get("elapsed_seconds"),
                        scanner_exit_code=case.get("scanner_exit_code"), errors=list(case.get("errors", [])),
                        notes=[], **{key: metrics.get(key) for key in (
                            "total", "evaluated", "inconclusive", "violations", "security_violations",
                            "availability_violations")})
        if case.get("rule") is None:
            complete = report is not None and evidence_complete(report)
            violations = metrics.get("violations") or 0
            clean["runs"] += 1
            clean["evaluated_probes"] += metrics.get("evaluated") or 0
            clean["false_alerts"] += violations
            if not complete:
                clean["incomplete_runs"] += 1
            if violations:
                clean["runs_with_false_alerts"] += 1
            if complete and not violations:
                clean["clean_runs"] += 1
            row.update(observability="clean_control", evidence_complete=complete,
                       outcome="clean" if complete and not violations else "false_alert" if violations else "incomplete")
        else:
            label = labels.get(case_id)
            if label is None:
                row.update(observability="error", outcome="label_error",
                           notes=[f"{case_id} is not in mutations.json"])
            else:
                detection = match_detection(label, report)
                row.update(observability=detection.observability, outcome=detection.outcome,
                           expected_violations=detection.expected_violations, matched=detection.matched,
                           missed=detection.missed, inconclusive_cells=detection.inconclusive,
                           unexpected=detection.unexpected, evidence_complete=detection.evidence_complete,
                           notes=list(detection.notes))
                if report is None and case.get("status") not in (None, "detected", "no_mismatch_observed", "inconclusive"):
                    row["notes"].append(f"batch status {case.get('status')}")
        cases.append(row)
    clean["probe_false_alert_rate"] = _ratio(clean["false_alerts"], clean["evaluated_probes"])
    generated = Counter(mutation.rule for mutation in manifest.mutations)
    return {"format_version": FORMAT_VERSION, "kind": "v2_batch", "generated_at": _now(),
            "directory": str(directory), "configuration": configuration, "scope": SCOPE,
            "baseline_hash": plan["baseline_hash"], "planned_cells": len(plan_cells(plan)),
            "batch_phase": summary.get("phase"), "batch_exit_code": summary.get("exit_code"),
            "generation": summary.get("generation"), "probe_settings": summary.get("probe_settings"),
            "generated_mutations": dict(sorted(generated.items())),
            "label_observability": dict(Counter(label.observability for label in labels.values())),
            "rules_not_generated": [rule for rule in TCP_RULES if rule not in generated],
            "clean_controls": [clean], "cases": cases,
            "classes": aggregate_classes(cases, configuration, TCP_RULES),
            "limitations": list(LIMITATIONS)}


def evaluate_suite(directory: str | Path, summary: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate a ``standard``/``all`` suite root by evaluating each child batch."""
    directory = Path(directory)
    summary = summary if summary is not None else _read_json(directory / "summary.json")
    configurations, problems = [], []
    for entry in summary.get("configurations", []):
        child = _resolve(directory, entry.get("output_directory"), Path(entry.get("output_directory", "")).name)
        try:
            configurations.append(evaluate_batch(child))
        except (OSError, ValueError, KeyError) as exc:
            problems.append(f"{entry.get('configuration')}: {exc}")
    cases = [case for evaluation in configurations for case in evaluation["cases"]]
    return {"format_version": FORMAT_VERSION, "kind": "v2_suite", "generated_at": _now(), "directory": str(directory),
            "scope": SCOPE, "suite_phase": summary.get("phase"), "suite_exit_code": summary.get("exit_code"),
            "configurations": configurations, "problems": problems,
            "clean_controls": [row for evaluation in configurations for row in evaluation["clean_controls"]],
            "cases": cases, "classes": [row for evaluation in configurations for row in evaluation["classes"]],
            "classes_all": aggregate_classes(cases, "all", TCP_RULES),
            "limitations": list(LIMITATIONS)}


def evaluate_v3_suite(directory: str | Path, summary: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate a v3 fixture suite from its per-phase scanner results.

    The fault phase scanner run supplies detection evidence when it contains a
    violation tagged with the injected class. Baseline and restored phases are
    clean controls. Fixture assertions are harness checks, not detector output,
    and are reported only as ``fixture_status``.
    """
    directory = Path(directory)
    summary = summary if summary is not None else _read_json(directory / "summary.json")
    cases, clean = [], {}
    for case in summary.get("cases", []):
        config, fault = case.get("config"), case.get("fault")
        case_dir = _resolve(directory, case.get("directory"), config, fault)
        expected_path = case_dir / "expected_fault.json"
        expected_class = _read_json(expected_path).get("class", fault) if expected_path.is_file() else fault
        control = clean.setdefault(config, {"configuration": config, "runs": 0, "clean_runs": 0,
                                            "runs_with_false_alerts": 0, "incomplete_runs": 0,
                                            "evaluated_probes": 0, "false_alerts": 0})
        row = _case_row(configuration=config, case_id=f"{config}/{fault}", rule=fault, category=case.get("family"),
                        source="v3", batch_status=case.get("status"), observability="observable",
                        expected_violations=None, errors=[], notes=[], elapsed_seconds=_elapsed(case))
        scanner_seen = False
        for phase in case.get("phases", []):
            scanner = phase.get("scanner")
            if not scanner:
                continue
            scanner_seen = True
            results_path = _resolve(case_dir, scanner.get("results"), phase["phase"], "scanner", "results.json")
            results = _read_json(results_path) if results_path.is_file() else None
            observations = (results or {}).get("observations", [])
            violations = [o for o in observations if o.get("status") == "violation"]
            inconclusive = [o for o in observations if o.get("status") == "inconclusive"]
            completed = results is not None and results.get("status") == "completed"
            if phase["phase"] == "fault":
                tagged = [o for o in violations if expected_class in o.get("classes", [])]
                other = [o for o in violations if expected_class not in o.get("classes", [])]
                row.update(matched=len(tagged), unexpected=len(other), inconclusive_cells=len(inconclusive),
                           missed=0, total=len(observations), evaluated=len(observations) - len(inconclusive),
                           inconclusive=len(inconclusive), violations=len(violations),
                           evidence_complete=completed and not inconclusive)
                if results is None:
                    row["outcome"] = "evidence_missing"
                elif tagged:
                    row["outcome"] = "detected_with_unexpected" if other else "detected"
                elif other:
                    row["outcome"] = "unexpected_findings"
                elif inconclusive or not completed:
                    row["outcome"] = "inconclusive"
                else:
                    row["outcome"], row["missed"] = "missed", 1
                    row["notes"].append("fault phase scanner run completed without a class-tagged violation")
            else:
                control["runs"] += 1
                control["evaluated_probes"] += len(observations) - len(inconclusive)
                control["false_alerts"] += len(violations)
                if violations:
                    control["runs_with_false_alerts"] += 1
                if not completed or inconclusive:
                    control["incomplete_runs"] += 1
                elif not violations:
                    control["clean_runs"] += 1
        if not scanner_seen:
            row.update(outcome="fixture_only", observability="fixture_only",
                       notes=["no scanner phase results; fixture assertions are not detector output"])
        row["notes"].append(f"fixture_status={case.get('status')}")
        cases.append(row)
    for control in clean.values():
        control["probe_false_alert_rate"] = _ratio(control["false_alerts"], control["evaluated_probes"])
    rules = list(dict.fromkeys([case["rule"] for case in cases] + PROTOCOL_RULES))
    configs = list(dict.fromkeys(case["configuration"] for case in cases))
    return {"format_version": FORMAT_VERSION, "kind": "v3_suite", "generated_at": _now(), "directory": str(directory),
            "scope": "explicit-intent protocol fixtures (scanner v3)", "suite_status": summary.get("status"),
            "clean_controls": [clean[config] for config in configs], "cases": cases,
            "classes": [row for config in configs for row in aggregate_classes(
                [case for case in cases if case["configuration"] == config], config, rules)],
            "classes_all": aggregate_classes(cases, "all", rules),
            "limitations": list(LIMITATIONS) + [
                "v3 detection counts class-tagged scanner violations in the fault phase; expected cells are "
                "fixed by the recipe rather than labeled per cell.",
                "Ten recipes on three configurations are not thirty distinct classes.",
            ]}


def _elapsed(case: dict[str, Any]) -> float | None:
    try:
        started = datetime.fromisoformat(case["started_at"])
        finished = datetime.fromisoformat(case["completed_at"])
    except (KeyError, TypeError, ValueError):
        return None
    return round((finished - started).total_seconds(), 3)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def aggregate_classes(cases: list[dict[str, Any]], configuration: str, rules: list[str]) -> list[dict[str, Any]]:
    """One row per rule class with every count and its denominators."""
    rows = []
    present = [rule for rule in dict.fromkeys(case["rule"] for case in cases if case["rule"]) if rule not in rules]
    for rule in list(rules) + present:
        selected = [case for case in cases if case["rule"] == rule]
        outcomes = Counter(case["outcome"] for case in selected)
        observability = Counter(case["observability"] for case in selected)
        observable_complete = sum(1 for case in selected
                                  if case["observability"] == "observable" and case.get("evidence_complete"))
        detected = sum(outcomes[name] for name in DETECTION_OUTCOMES)
        detected_complete = sum(1 for case in selected if case["outcome"] in DETECTION_OUTCOMES
                                and case["observability"] == "observable" and case.get("evidence_complete"))
        elapsed = [case["elapsed_seconds"] for case in selected if isinstance(case.get("elapsed_seconds"), (int, float))]
        rows.append({
            "configuration": configuration, "rule": rule,
            "category": RULE_CATEGORIES.get(rule) or next((c["category"] for c in selected if c.get("category")), None),
            "attempted": len(selected),
            "evidence_complete": sum(1 for case in selected if case.get("evidence_complete")),
            "observable": observability["observable"], "observable_complete": observable_complete,
            "detected": detected, "partially_detected": outcomes["partially_detected"],
            "missed": outcomes["missed"], "inconclusive": outcomes["inconclusive"],
            "unexpected_findings": outcomes["unexpected_findings"] + outcomes["detected_with_unexpected"],
            "control_loss_only": observability["control_loss_only"],
            "control_loss_confirmed": outcomes["control_loss_confirmed"],
            "unobservable": observability["unobservable"], "no_effect_confirmed": outcomes["no_effect_confirmed"],
            "evidence_missing": outcomes["evidence_missing"], "unsupported": outcomes["unsupported"],
            "label_errors": outcomes["label_error"],
            "detection_rate": _ratio(detected_complete, observable_complete),
            "detection_rate_all_attempts": _ratio(detected, observability["observable"]),
            "elapsed_median_seconds": round(statistics.median(elapsed), 3) if elapsed else None,
        })
    return rows


def evaluate(directory: str | Path) -> dict[str, Any]:
    """Detect the saved layout and evaluate it."""
    directory = Path(directory)
    summary = _read_json(directory / "summary.json")
    if not isinstance(summary, dict):
        raise ValueError("summary.json must be an object")
    if summary.get("kind") == "standard_config_suite":
        return evaluate_suite(directory, summary)
    if summary.get("kind") == "fixed_protocol_fixture_tests":
        return evaluate_v3_suite(directory, summary)
    if summary.get("kind") == "v3_mutation_campaign":
        from .v3_campaign import evaluate_campaign
        return evaluate_campaign(directory)
    if summary.get("format_version") == 2 and "cases" in summary:
        return evaluate_batch(directory, summary)
    raise ValueError("Unrecognized campaign layout; expected a v2 batch, a v2 suite root, or a v3 suite")


def _fmt(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value)


def _table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    lines.extend("| " + " | ".join(_fmt(cell) for cell in row) + " |" for row in rows)
    return "\n".join(lines)


def format_markdown(report: dict[str, Any]) -> str:
    parts = [f"# Campaign evaluation: {Path(report['directory']).name}", "",
             f"Generated {report['generated_at']} from `{report['directory']}` ({report['kind']}). "
             f"Scope: {report['scope']}.", ""]
    parts += ["## Clean controls", "",
              _table(["Configuration", "Runs", "Clean runs", "Runs with false alerts", "Incomplete runs",
                      "Evaluated probes", "False alerts", "Probe false-alert rate"],
                     [[row[field] for field in CLEAN_FIELDS] for row in report["clean_controls"]]), ""]
    class_rows = report.get("classes_all") or report["classes"]
    headers = ["Class", "Attempted", "Observable", "Observable w/ complete evidence", "Detected", "Partial",
               "Missed", "Inconclusive", "Unexpected", "Control-loss only", "Unobservable", "Evidence missing",
               "Detection rate"]
    fields = ["rule", "attempted", "observable", "observable_complete", "detected", "partially_detected", "missed",
              "inconclusive", "unexpected_findings", "control_loss_only", "unobservable", "evidence_missing",
              "detection_rate"]
    title = "## Detection by class" + (" (all configurations)" if report.get("classes_all") else "")
    parts += [title, "", _table(headers, [[row[field] for field in fields] for row in class_rows]), ""]
    if report.get("classes_all"):
        for configuration in dict.fromkeys(row["configuration"] for row in report["classes"]):
            rows = [row for row in report["classes"] if row["configuration"] == configuration and row["attempted"]]
            parts += [f"### {configuration}", "", _table(headers, [[row[field] for field in fields] for row in rows]), ""]
    outcomes = Counter(case["outcome"] for case in report["cases"] if case["rule"])
    parts += ["## Mutation case outcomes", "",
              _table(["Outcome", "Cases"], [[name, count] for name, count in sorted(outcomes.items())]), ""]
    parts += ["## Reading these tables", "",
              "- Detection rate = detected / observable cases with complete evidence; the second denominator "
              "(observable attempted) is in `classes.csv`.",
              "- Observable: the expected-effect label predicts at least one changed verdict in the scanned scope.",
              "- Control-loss only: the label predicts only a lost local service control (reported inconclusive).",
              "- Unobservable: no planned cell changes; the case is a true negative for this scope, not a miss.",
              "- Unexpected: violations outside the predicted cells; investigate the label and the run.", ""]
    parts += ["## Limitations", ""] + [f"- {item}" for item in report["limitations"]] + [""]
    if report.get("problems"):
        parts += ["## Problems", ""] + [f"- {item}" for item in report["problems"]] + [""]
    return "\n".join(parts)


def write_campaign(report: dict[str, Any], output: str | Path) -> None:
    """Write campaign.json, cases.csv, classes.csv, clean_controls.csv, and campaign.md."""
    output = Path(output)
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("Use a new or empty output directory to preserve earlier evaluations")
    output.mkdir(parents=True, exist_ok=True)
    (output / "campaign.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    class_rows = report["classes"] + report.get("classes_all", [])
    for name, fields, rows in (("cases.csv", CASE_FIELDS, report["cases"]), ("classes.csv", CLASS_FIELDS, class_rows),
                               ("clean_controls.csv", CLEAN_FIELDS, report["clean_controls"])):
        with (output / name).open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(fields), extrasaction="ignore", restval="",
                                    lineterminator="\n")
            writer.writeheader()
            for row in rows:
                writer.writerow({key: (" | ".join(map(str, value)) if isinstance(value, list) else value)
                                 for key, value in row.items()})
    (output / "campaign.md").write_text(format_markdown(report), encoding="utf-8")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="verifier campaign", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("directory", type=Path, help="saved v2 batch/suite root or v3 suite directory")
    parser.add_argument("-o", "--output", type=Path, help="new or empty directory for the evaluation files")
    args = parser.parse_args(argv)
    try:
        report = evaluate(args.directory)
        if args.output is not None:
            write_campaign(report, args.output)
        print(format_markdown(report))
        if args.output is not None:
            print(f"Evaluation: {args.output / 'campaign.json'}")
        problems = report.get("problems") or any(case["outcome"] in ("label_error", "evidence_missing")
                                                  for case in report["cases"] if case["rule"])
        return 2 if problems else 0
    except (ValueError, OSError, KeyError) as exc:
        print(f"verifier campaign: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
