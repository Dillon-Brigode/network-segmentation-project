"""Match a mutation's expected observable effect against a verification report.

Detection is a per-cell comparison: an expected violation counts as matched
only when the saved report records the same violation verdict for the same
observer, destination, and port. A policy mismatch elsewhere is an unexpected
finding, never evidence that the injected fault was detected. Expected cells
that the report scores inconclusive are counted separately from misses, so
incomplete evidence is visible instead of inflating either rate.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from .labels import VIOLATION_VERDICTS, MutationLabel

OUTCOMES = (
    "detected", "detected_with_unexpected", "partially_detected", "missed", "inconclusive",
    "control_loss_confirmed", "control_loss_not_observed", "no_effect_confirmed",
    "unexpected_findings", "evidence_missing", "unsupported", "label_error",
)
DETECTION_OUTCOMES = frozenset({"detected", "detected_with_unexpected"})


@dataclass
class DetectionResult:
    mutation_id: str
    rule: str
    observability: str
    outcome: str
    expected_violations: int = 0
    matched: int = 0
    missed: int = 0
    inconclusive: int = 0
    unexpected: int = 0
    evidence_complete: bool = False
    matched_cells: list[dict[str, Any]] = field(default_factory=list)
    missed_cells: list[dict[str, Any]] = field(default_factory=list)
    inconclusive_cells: list[dict[str, Any]] = field(default_factory=list)
    unexpected_cells: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def cell_key(row: dict[str, Any]) -> tuple[str, str, int]:
    return (row["source"], row["destination"], row["port"])


def _cell(row: dict[str, Any], **extra: Any) -> dict[str, Any]:
    cell = {key: row[key] for key in ("source", "destination", "port") if key in row}
    cell.update(extra)
    return cell


def evidence_complete(report: dict[str, Any]) -> bool:
    metrics = report.get("metrics", {})
    return not report.get("errors") and not metrics.get("inconclusive") and bool(metrics.get("total"))


def match_detection(label: MutationLabel | dict[str, Any], report: dict[str, Any] | None) -> DetectionResult:
    """Compare expected cells from ``label`` with the records of a saved ``report.json``."""
    data = label.to_dict() if isinstance(label, MutationLabel) else label
    result = DetectionResult(data["mutation_id"], data["rule"], data["observability"], "evidence_missing",
                             expected_violations=len(data["expected_violations"]))
    if data["observability"] == "error":
        result.outcome = "label_error"
        result.notes.extend(data.get("errors", []))
        return result
    if data["observability"] == "unsupported":
        result.outcome = "unsupported"
        result.notes.extend(data.get("limitations", []))
        return result
    if report is None:
        result.notes.append("no verification report for this case")
        return result
    records = {cell_key(row): row for row in report.get("records", [])}
    result.evidence_complete = evidence_complete(report)
    expected = {cell_key(cell): cell["verdict"] for cell in data["expected_violations"]}
    observed = {key: row["verdict"] for key, row in records.items() if row["verdict"] in VIOLATION_VERDICTS}
    for key, verdict in sorted(expected.items()):
        row = records.get(key)
        if row is not None and row["verdict"] == verdict:
            result.matched_cells.append(_cell(row, verdict=verdict))
        elif row is None or row["verdict"] == "inconclusive":
            result.inconclusive_cells.append(_cell({"source": key[0], "destination": key[1], "port": key[2]},
                                                   expected_verdict=verdict,
                                                   observed=None if row is None else row["outcome"]))
        else:
            result.missed_cells.append(_cell(row, expected_verdict=verdict, observed_verdict=row["verdict"]))
    for key, verdict in sorted(observed.items()):
        if expected.get(key) != verdict:
            result.unexpected_cells.append(_cell(records[key], verdict=verdict, expected=records[key]["expected"]))
    result.matched, result.missed = len(result.matched_cells), len(result.missed_cells)
    result.inconclusive, result.unexpected = len(result.inconclusive_cells), len(result.unexpected_cells)
    observability = data["observability"]
    if observability == "observable":
        if result.matched == len(expected):
            result.outcome = "detected_with_unexpected" if result.unexpected else "detected"
        elif result.matched:
            result.outcome = "partially_detected"
        elif result.missed:
            result.outcome = "missed"
        else:
            result.outcome = "inconclusive"
    elif observability == "control_loss_only":
        expected_inconclusive = {cell_key(cell) for cell in data["expected_inconclusive"]}
        lost = all(key not in records or records[key]["verdict"] == "inconclusive" for key in expected_inconclusive)
        if observed:
            result.outcome = "unexpected_findings"
        else:
            result.outcome = "control_loss_confirmed" if lost else "control_loss_not_observed"
    else:
        if observed:
            result.outcome = "unexpected_findings"
        else:
            result.outcome = "no_effect_confirmed" if result.evidence_complete else "inconclusive"
    if result.unexpected and result.outcome not in ("unexpected_findings", "detected_with_unexpected"):
        result.notes.append(f"{result.unexpected} violation(s) outside the expected effect")
    if not result.evidence_complete:
        result.notes.append("verification evidence is incomplete; inspect report errors and inconclusive counts")
    return result
