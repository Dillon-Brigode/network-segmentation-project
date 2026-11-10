"""Expected-effect labels and saved-evidence verification for v3 campaigns.

TCP predictions reuse Dillon's forwarding model and classifier, with actual
named endpoints instead of dedicated observers. Protocol predictions describe
the fixed v3 probe scope; an unprobed target is not automatically a miss.
"""
from __future__ import annotations

from ipaddress import IPv4Address
import json
from pathlib import Path

from .classify import classify
from .detection import match_detection
from .labels import TCP_SCOPE_CATEGORIES
from .topology import ForwardingModel, Observer


def same_intent(frozen, bound):
    import copy
    normalized = copy.deepcopy(bound)
    for endpoint in normalized["endpoints"].values():
        if endpoint["transport"]["kind"] != "pid":
            return False
        endpoint["transport"] = {"kind": "pid", "pid": 1}
    expected = {c["id"]: c for c in frozen["checks"]}
    for check in normalized["checks"]:
        if check["id"] not in expected:
            return False
        if check["kind"] == "mdns":
            original = expected[check["id"]]["instance"]
            before, after = original.split("campaign-placeholder")
            if not check["instance"].startswith(before) or not check["instance"].endswith(after):
                return False
            check["instance"] = original
    return normalized == frozen


def connected(model, source, destination, port):
    attachment = model.host_attachment(source)
    target = model.host_by_ip(destination)
    if attachment.interface is None or target is None:
        return False
    if attachment.interface.ip == IPv4Address(destination):
        return True
    if attachment.problems or attachment.vlan is None or attachment.gateway is None:
        return False
    observer = Observer(source, attachment.vlan, attachment.interface, attachment.gateway, attachment.switch)
    if IPv4Address(destination) in attachment.interface.network:
        other = model.host_attachment(target)
        return (not other.problems and other.vlan == attachment.vlan
                and model.l2_connected(attachment.vlan, attachment.switch, other.switch)
                and not model._host_reply(other, observer))
    if attachment.gateway not in attachment.interface.network:
        return False
    return model.cross_vlan(observer, destination, port).reachable


def cell(check, verdict):
    # Check IDs also distinguish identity/discovery checks sharing an IP/port.
    return {"source": check["id"], "destination": check["id"],
            "port": check.get("port", check.get("external_port", 0)), "verdict": verdict}


def violation(check):
    return "unexpected_unreachability" if check["expect"] else "unexpected_reachability"


def tcp_checks(plan, spec):
    return [c for c in plan["checks"] if c["id"].startswith("tcp.")
            or (spec["recipe"]["family"] == "firewall" and c["kind"] == "tcp")]


def predict_tcp(bundle, checks, plan):
    model = ForwardingModel(bundle)
    predictions = {}
    for check in checks:
        name = check["source"]
        if name.startswith("host."):
            host = name.removeprefix("host.")
        else:
            host = plan["origin"]["role_hosts"][name.removeprefix("fixture.")]
        predictions[check["id"]] = connected(model, host, check["host"], check["port"])
    verdicts = {}
    for check in checks:
        healthy = all(predictions.get(control, False) for control in check["controls"])
        verdicts[check["id"]] = classify("allow" if check["expect"] else "deny",
            "connected" if predictions[check["id"]] else "timeout", healthy).verdict
    return verdicts


def label(baseline, mutant, mutation, plan, spec):
    expected, inconclusive, errors = [], [], []
    if mutation.category in TCP_SCOPE_CATEGORIES:
        checks = tcp_checks(plan, spec)
        before, after = predict_tcp(baseline, checks, plan), predict_tcp(mutant, checks, plan)
        for check in checks:
            if before[check["id"]] not in ("expected_reachability", "consistent_with_deny"):
                errors.append(f"Baseline model disagrees with intent for {check['id']}")
            verdict = after[check["id"]]
            if verdict.startswith("unexpected_"):
                expected.append(cell(check, verdict))
            elif verdict == "inconclusive":
                inconclusive.append(cell(check, verdict))
        scope = "actual_endpoint_ipv4_tcp"
    else:
        checks = plan["checks"]
        metadata, roles = mutation.metadata, spec["roles"]
        rule, recipe = mutation.rule, spec["recipe"]["id"]
        affected = []
        restricted = metadata.get("added_vlan") == roles["restricted"]["vlan"]
        if rule == recipe:
            if rule == "MDNS_REFLECTOR_SCOPE_LEAK" and restricted:
                affected = ["excluded-public", "excluded-private"]
            elif rule == "MDNS_SERVICE_FILTER_LEAK":
                affected = ["filtered-service"]
            elif rule == "UPNP_UNTRUSTED_CLIENT_MAPPING" and restricted:
                affected = ["restricted-mapping"]
            elif rule == "UPNP_THIRD_PARTY_MAPPING":
                affected = ["restricted-mapping"]
            elif rule == "IGMP_NONMEMBER_FLOOD" and metadata.get("host") == roles["nonmember"]["name"]:
                affected = ["multicast-scope"]
            elif rule == "IGMP_INTERVLAN_FORWARD_LEAK" and restricted:
                affected = ["multicast-scope"]
            elif rule == "HAIRPIN_SOURCE_SCOPE_BYPASS" and restricted:
                affected = ["restricted-reflection"]
            elif rule == "HAIRPIN_WRONG_BACKEND":
                affected = ["trusted-reflection"]
        for check in checks:
            if check["id"] in {"protocol." + item for item in affected}:
                expected.append(cell(check, violation(check)))
        scope = "fixed_protocol_checks_and_endpoint_tcp"
    return {"mutation_id": mutation.id, "rule": mutation.rule, "baseline_hash": baseline.baseline_hash(),
            "scope": scope, "scope_checks": [c["id"] for c in checks],
            "observability": "error" if errors else "observable" if expected else "control_loss_only" if inconclusive else "unobservable",
            "expected_violations": expected, "expected_inconclusive": inconclusive, "errors": errors,
            "basis": "Configuration-only forwarding model for actual-endpoint TCP; metadata/recipe scope for protocol checks",
            "limitations": ["A predicted effect is a model hypothesis, not a live result.",
                            "Legacy TCP labels exclude supplementary protocol checks.",
                            "Unobservable means no predicted change in these planned checks, not a harmless fault."]}


def verify(label_data, plan, scanner_directory):
    """Use saved raw TCP evidence with the existing classifier and detection matcher."""
    directory = Path(scanner_directory)
    results = json.loads((directory / "results.json").read_text())
    if not same_intent(plan, json.loads((directory / "intent.json").read_text())):
        raise ValueError("Scanner intent differs from the frozen baseline beyond PID/publisher bindings")
    observations = {row["id"]: row for row in results["observations"]}
    if len(observations) != len(results["observations"]):
        raise ValueError("Duplicate scanner observations")
    checks = {c["id"]: c for c in plan["checks"]}
    records, errors = [], []
    if results.get("status") != "completed" or results.get("cleanup_errors"):
        errors.append("Scanner collection or cleanup is incomplete")
    if any(row.get("cleanup_pending") for row in results["observations"]):
        errors.append("A scanner operation has pending cleanup")
    scoped = label_data["scope_checks"]
    for name in scoped:
        check, observation = checks[name], observations.get(name)
        status = observation.get("status") if observation else "inconclusive"
        if status not in ("pass", "violation", "inconclusive"):
            status = "inconclusive"
        outcome = "not_observed"
        if observation and name.startswith("tcp."):
            raw_path = directory / observation["evidence_file"]
            raw = json.loads(raw_path.read_text())
            evidence = raw.get("evidence", {})
            outcome = evidence.get("outcome", "probe_error")
            healthy = all(observations.get(c, {}).get("status") == "pass" for c in check["controls"])
            # Preserve scanner-side resource/route/collection uncertainty.
            if status == "inconclusive":
                verdict = "inconclusive"
            else:
                verdict = classify("allow" if check["expect"] else "deny", outcome, healthy).verdict
        else:
            verdict = ("inconclusive" if status == "inconclusive" else violation(check) if status == "violation"
                       else "expected_reachability" if check["expect"] else "consistent_with_deny")
            outcome = "probe_error" if status == "inconclusive" else "connected" if check["expect"] == (status == "pass") else "timeout"
        records.append(dict(cell(check, verdict), expected="allow" if check["expect"] else "deny", outcome=outcome))
    inconclusive = sum(r["verdict"] == "inconclusive" for r in records)
    report = {"records": records, "errors": errors, "metrics": {"total": len(records), "inconclusive": inconclusive,
              "violations": sum(r["verdict"].startswith("unexpected_") for r in records)}}
    detection = match_detection(label_data, report).to_dict()
    return {"format_version": 1, "label": label_data, "report": report, "detection": detection,
            "scanner_counts": results["counts"],
            "limitations": ["TCP verdicts are reclassified from raw evidence; protocol verdicts use the v3 scanner's protocol interpretation."]}


def evaluate_campaign(directory):
    """Adapt generated v3 trials to Dillon's existing campaign tables and rates."""
    from collections import Counter
    from datetime import datetime, timezone
    from permutation_engine.rules import RULES
    from .campaign import _case_row, aggregate_classes, LIMITATIONS
    directory = Path(directory)
    summary = json.loads((directory / "summary.json").read_text())
    manifest = json.loads((directory / "manifest.json").read_text())
    cases, clean, problems = [], [], []
    for key, control in summary["baselines"].items():
        for attempt in control.get("attempts", []):
            path = directory / attempt / "scanner/results.json"
            results = json.loads(path.read_text()) if path.is_file() else {}
            lifecycle = directory / attempt / "runtime/lifecycle.json"
            stopped = lifecycle.is_file() and json.loads(lifecycle.read_text()).get("stage") == "stopped"
            counts = results.get("counts", {})
            complete = (results.get("status") == "completed" and not counts.get("inconclusive")
                        and not results.get("cleanup_errors") and stopped)
            clean.append({"configuration": manifest["contexts"][key]["config"], "runs": 1,
                          "clean_runs": int(complete and not counts.get("violation")),
                          "runs_with_false_alerts": int(bool(counts.get("violation"))),
                          "incomplete_runs": int(not complete),
                          "evaluated_probes": sum(counts.get(s, 0) for s in ("pass", "violation")),
                          "false_alerts": counts.get("violation", 0),
                          "implementation_hash": control.get("attempt_implementations", {}).get(attempt, control.get("implementation_hash")),
                          "probe_false_alert_rate": counts.get("violation", 0) / max(1, sum(counts.get(s, 0) for s in ("pass", "violation")))})
    for case in summary["cases"]:
        expected = json.loads((directory / "labels" / (case["case_id"] + ".json")).read_text())
        row = _case_row(configuration=case["config"], case_id=case["case_id"], rule=case["rule"],
                        category=case["category"], source="v3-generated", batch_status=case["status"],
                        observability=expected["observability"], expected_violations=len(expected["expected_violations"]),
                        notes=[expected["scope"]], errors=[case["error"]] if case.get("error") else [])
        row["implementation_hash"] = case.get("implementation_hash")
        path = directory / case["verification"] if case.get("verification") else None
        if path is not None and path.is_file():
            verification = json.loads(path.read_text())
            detection = verification["detection"]
            row.update({k: detection[k] for k in ("outcome", "matched", "missed", "unexpected", "evidence_complete")})
            row["inconclusive_cells"] = detection["inconclusive"]
            row.update(verification["report"]["metrics"])
            row["evaluated"] = row["total"] - row["inconclusive"]
            row["errors"] += verification["report"]["errors"]
            trial = path.parent / "trial.json"
            if trial.is_file():
                row["elapsed_seconds"] = json.loads(trial.read_text())["elapsed_seconds"]
        elif case["status"] == "pending":
            row["outcome"] = "not_run"
        else:
            row["outcome"] = "evidence_missing"
        cases.append(row)
    attempted = [c for c in cases if c["outcome"] != "not_run"]
    rules = [r.name for r in RULES]
    return {"format_version": 1, "kind": "v3_mutation_campaign", "generated_at": datetime.now(timezone.utc).isoformat(),
            "directory": str(directory), "scope": "Configuration-labeled actual-endpoint TCP and fixed v3 protocol checks",
            "cases": cases, "clean_controls": clean, "problems": problems,
            "classes": [row for config in sorted({c["configuration"] for c in cases})
                        for row in aggregate_classes([c for c in attempted if c["configuration"] == config], config, rules)],
            "classes_all": aggregate_classes(attempted, "all", rules),
            "outcomes": dict(Counter(c["outcome"] for c in cases)),
            "limitations": list(LIMITATIONS) + [
                "These labels use actual named endpoints, not the older dedicated-observer scope.",
                "Pending cases remain in cases.csv as not_run and are excluded from attempted-class denominators.",
                "TCP evidence is independently reclassified; protocol scoring uses the scanner's protocol interpretation.",
                "Expected protocol effects apply to fixed probe roles; mutations of unprobed roles are unobservable.",
                "Readiness-to-alert timestamps are not fault-injection-to-alert latency."]}
