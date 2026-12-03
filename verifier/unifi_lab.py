"""Compare saved TCP lab observations with the frozen scanner intent."""

from collections import Counter
from pathlib import Path
import json

from netfish.scanner.model import digest

from .classify import OUTCOMES, classify


def read(path):
    return json.loads(path.read_text())


def classify_check(plan, check, evidence, controls_ok):
    expected = "allow" if check["expect"] else "deny"
    outcome = evidence.get("outcome", "probe_error")
    if (not isinstance(outcome, str) or outcome not in OUTCOMES
            or evidence.get("connected") is not (outcome == "connected")):
        outcome = "probe_error"
    if expected == "allow" and outcome == "connected":
        backend = evidence.get("backend")
        nonce = evidence.get("nonce")
        if (not isinstance(backend, dict) or not isinstance(nonce, str) or not nonce
                or backend.get("nonce") != nonce or not isinstance(backend.get("identity"), str)):
            return "inconclusive", outcome, "The connection lacks a nonce-matched test listener identity"
        if backend["identity"] != check["identity"]:
            return "unexpected_backend_identity", outcome, "The connection reached a different test listener"
        local, peer = backend.get("local"), backend.get("peer")
        if (not isinstance(local, list) or local[:2] != [check["host"], check["port"]]
                or not isinstance(peer, list) or peer[:1] != [plan["endpoints"][check["source"]]["ip"]]):
            return "inconclusive", outcome, "The listener did not observe the expected source and destination"
        if check["controls"] and not controls_ok:
            return "inconclusive", outcome, "Required test listener controls did not pass"
    if expected == "deny" and outcome == "network_unreachable":
        return "inconclusive", outcome, "The source had no usable route to test the deny policy"
    result = classify(expected, outcome, controls_ok, measurement_interference=bool(evidence.get("resource_exhaustion")))
    return result.verdict, outcome, result.reason


def verify(plan, scanner_directory):
    """Re-score raw checks, independently establishing each local health control."""
    directory = Path(scanner_directory)
    results = read(directory / "results.json")
    expected_hash = digest(plan)
    if plan != read(directory / "intent.json") or expected_hash != results.get("intent_hash"):
        raise ValueError("Saved scanner intent differs from the frozen verification plan")
    checks = {check["id"]: check for check in plan["checks"]}
    observations = {row["id"]: row for row in results["observations"]}
    if len(observations) != len(results["observations"]) or observations.keys() - checks.keys():
        raise ValueError("Saved scanner observations contain duplicate or unplanned check IDs")
    if any(check["kind"] != "tcp" or not check.get("identity")
           or any(checks[control]["controls"] for control in check["controls"]) for check in checks.values()):
        raise ValueError("UniFi lab verification requires TCP identity checks and local health controls")
    errors = []
    if results.get("status") != "completed" or results.get("cleanup_errors"):
        errors.append("Scanner collection or cleanup is incomplete")
    records = {}
    for check in sorted(checks.values(), key=lambda item: bool(item["controls"])):
        name = check["id"]
        observation = observations.get(name, {})
        evidence_file = f"checks/{name}.json"
        outcome = "not_observed"
        if observation:
            try:
                if observation.get("evidence_file") != evidence_file or observation.get("cleanup_pending"):
                    raise ValueError("Unexpected evidence path or pending cleanup")
                raw = read(directory / evidence_file)
                if (raw.get("id"), raw.get("kind"), raw.get("expected"), raw.get("completed_at")) != (
                        name, "tcp", check["expect"], observation.get("completed_at")) or not raw.get("completed_at"):
                    raise ValueError("Evidence does not match the completed observation")
                evidence = raw.get("evidence", {})
                if not isinstance(evidence, dict):
                    raise ValueError("Expected a TCP evidence object")
                healthy = bool(check["controls"]) and all(records[control]["status"] == "pass" for control in check["controls"])
                verdict, outcome, reason = classify_check(plan, check, evidence, healthy)
            except (OSError, ValueError, AttributeError) as exc:
                verdict, outcome, reason = "inconclusive", "probe_error", str(exc)
                errors.append(f"{name}: {reason}")
        else:
            verdict, reason = "inconclusive", "The planned observation is missing"
        status = "violation" if verdict.startswith("unexpected_") else "inconclusive" if verdict == "inconclusive" else "pass"
        records[name] = {"id": name, "expected": "allow" if check["expect"] else "deny",
                         "source": check["source"], "destination": check["host"], "port": check["port"],
                         "status": status, "verdict": verdict, "outcome": outcome, "reason": reason,
                         "scanner_status": observation.get("status"), "evidence_file": evidence_file if observation else None}
    counts = dict(Counter(record["status"] for record in records.values()))
    return {"format_version": 1, "intent_hash": expected_hash,
            "status": "incomplete" if errors or counts.get("inconclusive") else "completed",
            "records": list(records.values()), "counts": counts, "errors": errors}
