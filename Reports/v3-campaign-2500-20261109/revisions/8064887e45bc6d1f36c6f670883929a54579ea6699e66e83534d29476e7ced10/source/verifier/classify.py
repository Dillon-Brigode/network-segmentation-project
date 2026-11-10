"""Classify NEW TCP connection observations without attributing failure causes."""
from __future__ import annotations

from dataclasses import dataclass


OUTCOMES = frozenset({
    "connected", "timeout", "refused", "network_unreachable", "probe_error",
    "not_observed",
})
VERDICTS = (
    "expected_reachability", "consistent_with_deny", "unexpected_reachability",
    "unexpected_unreachability", "inconclusive",
)


@dataclass(frozen=True)
class Classification:
    verdict: str
    category: str
    reason: str


def classify(expected: str, outcome: str, local_service_observed: bool,
             measurement_interference: bool = False) -> Classification:
    """A failed connection needs a positive local service control to be scored.

    Successful forbidden connections are violations even without a local control.
    A refusal does not establish that a declared service was reachable; it is
    treated like other failed connections, consistently with the scanner.
    """
    if expected not in ("allow", "deny"):
        raise ValueError("expected must be allow or deny")
    if not isinstance(outcome, str) or outcome not in OUTCOMES:
        raise ValueError(f"Unsupported probe outcome: {outcome}")
    if type(local_service_observed) is not bool:
        raise ValueError("local_service_observed must be a boolean")
    if type(measurement_interference) is not bool:
        raise ValueError("measurement_interference must be a boolean")
    if outcome == "connected":
        if expected == "deny":
            return Classification("unexpected_reachability", "security_violation",
                                  "A new TCP connection succeeded despite a deny expectation.")
        return Classification("expected_reachability", "pass",
                              "A new TCP connection succeeded as allowed.")
    if outcome == "not_observed":
        return Classification("inconclusive", "inconclusive", "The planned probe is missing.")
    if outcome == "probe_error":
        return Classification("inconclusive", "inconclusive", "The probe failed to execute reliably.")
    if measurement_interference:
        return Classification("inconclusive", "inconclusive",
                              "Resource pressure may have distorted the failed connection measurement.")
    if not local_service_observed:
        return Classification("inconclusive", "inconclusive",
                              "No successful local TCP control established service health.")
    if expected == "allow":
        return Classification("unexpected_unreachability", "availability_violation",
                              "The connection failed although a local control reached the service.")
    return Classification("consistent_with_deny", "pass",
                          "The connection failed with a healthy local control; the cause is unproven.")
