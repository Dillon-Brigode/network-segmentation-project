"""Summarize probe coverage and policy mismatches; undefined rates are None."""
from __future__ import annotations

from collections import Counter
from typing import Any, Iterable

from .classify import VERDICTS
from .results import ProbeResult


def calculate_metrics(records: Iterable[ProbeResult]) -> dict[str, Any]:
    """Return counts and rates in [0, 1], excluding inconclusive probes from scores.

    This measures agreement with intent, not detector precision/recall: those
    require independently labeled fault ground truth, which probes do not supply.
    """
    records = list(records)
    counts = Counter(record.verdict for record in records)
    if set(counts) - set(VERDICTS):
        raise ValueError("Unknown verification verdict")
    total = len(records)
    evaluated = total - counts["inconclusive"]
    violations = counts["unexpected_reachability"] + counts["unexpected_unreachability"]
    passes = evaluated - violations
    allow_count = sum(r.expected == "allow" and r.verdict != "inconclusive" for r in records)
    deny_count = evaluated - allow_count
    observed = sum(r.outcome != "not_observed" for r in records)

    def ratio(numerator, denominator):
        return numerator / denominator if denominator else None

    return {
        "total": total, "observed": observed, "missing": total - observed,
        "evaluated": evaluated, "inconclusive": counts["inconclusive"],
        "passed": passes, "violations": violations,
        "security_violations": counts["unexpected_reachability"],
        "availability_violations": counts["unexpected_unreachability"],
        "verdict_counts": {verdict: counts[verdict] for verdict in VERDICTS},
        "observation_coverage": ratio(observed, total),
        "evaluation_coverage": ratio(evaluated, total),
        "agreement_rate": ratio(passes, evaluated),
        "violation_rate": ratio(violations, evaluated),
        "unexpected_reachability_rate": ratio(counts["unexpected_reachability"], deny_count),
        "unexpected_unreachability_rate": ratio(counts["unexpected_unreachability"], allow_count),
    }
