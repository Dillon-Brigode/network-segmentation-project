"""Compare scanner v1 observations against a preserved observer plan."""
from __future__ import annotations

import math
from dataclasses import asdict
from ipaddress import IPv4Address, IPv4Interface
from typing import Any

from permutation_engine import ConfigBundle, SemanticModel, validate_bundle

from .classify import OUTCOMES, classify
from .metrics import calculate_metrics
from .results import ProbeResult, VerificationReport


def _object(value, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be an object")
    return value


def _list(value, label):
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list")
    return value


def _text(value, label):
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} must be a nonempty string")
    return value


def _integer(value, label, maximum):
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{label} must be an integer from 1 through {maximum}")
    return value


def _ip(value):
    return str(IPv4Address(_text(value, "IPv4 address")))


def _ports(value):
    ports = _list(value, "tcp_ports")
    return {_integer(port, "port", 65535) for port in ports}


def _validate_policy(policy):
    _object(policy, "policy")
    if "inter_vlan_default_action" not in policy:
        if "vlan_policies" in policy:
            raise ValueError("VLAN policies require inter_vlan_default_action")
        return
    if policy["inter_vlan_default_action"] not in ("allow", "deny"):
        raise ValueError("Invalid inter_vlan_default_action")
    for section in ("policies", "vlan_policies"):
        for rule in _list(policy.get(section, []), section):
            _object(rule, "policy rule")
            if rule.get("action") not in ("allow", "deny"):
                raise ValueError("Policy rule action must be allow or deny")
            protocol = rule.get("protocol", "any")
            if protocol not in ("tcp", "udp", "icmp", "any"):
                raise ValueError("Unsupported policy protocol")
            if "port" in rule and "ports" in rule:
                raise ValueError("Use port or ports, not both")
            if "ports" in rule or "port" in rule:
                ports = rule.get("ports", [rule.get("port")])
                if protocol not in ("tcp", "udp") or not _ports(ports):
                    raise ValueError("Policy ports require TCP/UDP and a nonempty list")
            if section == "vlan_policies":
                for key in ("source_vlan", "destination_vlan"):
                    _integer(rule.get(key), key, 4094)
                if rule["source_vlan"] == rule["destination_vlan"]:
                    raise ValueError("VLAN policy requires distinct VLANs")
            else:
                _text(rule.get("source"), "rule.source")
                _text(rule.get("destination"), "rule.destination")


def expected_action(policy: dict[str, Any], source_vlan: int, destination_vlan: int,
                    port: int) -> str:
    """Evaluate NEW TCP traffic from a dedicated observer, using first-match rules.

    Named-host rules cannot match the scanner's reserved observer addresses.
    Same-VLAN traffic bypasses forwarding enforcement. This function assumes a
    validated policy; compare() validates the entire policy before evaluating it.
    """
    if source_vlan == destination_vlan or "inter_vlan_default_action" not in policy:
        return "allow"
    for rule in policy.get("vlan_policies", []):
        if (rule["source_vlan"], rule["destination_vlan"]) != (source_vlan, destination_vlan):
            continue
        if rule.get("protocol", "any") not in ("tcp", "any"):
            continue
        ports = rule.get("ports", [rule["port"]] if "port" in rule else None)
        if ports is None or port in ports:
            return rule["action"]
    return policy["inter_vlan_default_action"]


def _validate_plan(plan, intent):
    _object(plan, "plan")
    if type(plan.get("format_version")) is not int or plan["format_version"] != 1:
        raise ValueError("Only scanner plan format_version 1 is supported")
    baseline_hash = _text(plan.get("baseline_hash"), "baseline_hash")
    if len(baseline_hash) != 64 or any(c not in "0123456789abcdef" for c in baseline_hash):
        raise ValueError("baseline_hash must be a SHA-256 hex digest")
    _validate_policy(plan.get("policy"))
    if "scope" in plan:
        _text(plan["scope"], "scope")
    sources, by_vlan = {}, {}
    for source in _list(plan.get("sources"), "sources"):
        _object(source, "source")
        name = _text(source.get("name"), "source.name")
        vlan = _integer(source.get("vlan"), "source.vlan", 4094)
        if name in sources or vlan in by_vlan:
            raise ValueError("Plan source names and VLANs must be unique")
        interface = IPv4Interface(_text(source.get("address"), "source.address"))
        gateway = IPv4Address(_ip(source.get("gateway")))
        if gateway not in interface.network or gateway == interface.ip:
            raise ValueError("Observer needs a distinct gateway in its subnet")
        if interface.ip in (interface.network.network_address, interface.network.broadcast_address):
            raise ValueError("Observer must use a usable host address")
        sources[name] = source
        by_vlan[vlan] = source
    if not sources:
        raise ValueError("Plan needs at least one observer source")
    targets = {}
    for target in _list(plan.get("targets"), "targets"):
        _object(target, "target")
        ip = _ip(target.get("ip"))
        vlan = _integer(target.get("vlan"), "target.vlan", 4094)
        if vlan not in by_vlan:
            raise ValueError("Target VLAN is outside the selected source VLANs")
        interface = IPv4Interface(by_vlan[vlan]["address"])
        if IPv4Address(ip) not in interface.network:
            raise ValueError("Target is outside its planned VLAN subnet")
        key = (vlan, ip)
        if key in targets:
            raise ValueError("Duplicate target in plan")
        targets[key] = _ports(target.get("tcp_ports"))
    if intent is not None:
        validate_bundle(intent)
        if baseline_hash != intent.baseline_hash() or plan["policy"] != intent.policy:
            raise ValueError("Preserved intent does not match the plan baseline hash/policy")
        model = SemanticModel.build(intent)
        used = {str(IPv4Interface(n["ip"]).ip) for n in intent.network["nodes"] if n.get("ip")}
        used.update(str(IPv4Interface(ref.ip).ip) for ref in model.router_vlans)
        used.update(str(IPv4Interface(link[f"{end}_ip"]).ip)
                    for link in intent.links["links"] for end in ("node1", "node2")
                    if link.get(f"{end}_ip"))
        for source in sources.values():
            interface = IPv4Interface(source["address"])
            gateways = [IPv4Interface(r.ip) for r in model.router_vlans if r.vlan == source["vlan"]]
            if len(gateways) != 1 or gateways[0].network != interface.network or str(gateways[0].ip) != source["gateway"]:
                raise ValueError("Observer gateway/subnet does not match preserved intent")
            if str(interface.ip) in used:
                raise ValueError("Observer address collides with a configured endpoint")
    return sources, by_vlan, targets


def _observations(workers, mode, sources, by_vlan, errors):
    """Validate worker identities so cross-VLAN rows cannot supply local controls."""
    rows, seen_workers, seen_rows = [], set(), set()
    for worker in _list(workers, mode):
        _object(worker, "worker")
        source = _object(worker.get("source"), "worker.source")
        name = _text(source.get("name"), "worker.source.name")
        if worker.get("mode") != mode or name not in sources:
            raise ValueError(f"Unknown {mode} worker identity or mode")
        planned = sources[name]
        _integer(source.get("vlan"), "worker.source.vlan", 4094)
        if any(source.get(k) != planned.get(k) for k in ("vlan", "address")):
            raise ValueError("Worker source VLAN/address does not match plan")
        if name in seen_workers:
            raise ValueError(f"Duplicate {mode} worker: {name}")
        seen_workers.add(name)
        for error in _list(worker.get("errors", []), "worker.errors"):
            errors.append(f"{mode} {name}: {_text(error, 'worker error')}")
        for row in _list(worker.get("observations"), "observations"):
            _object(row, "observation")
            source_vlan = _integer(row.get("source_vlan"), "source_vlan", 4094)
            if row.get("source") != name or source_vlan != planned["vlan"]:
                raise ValueError("Observation source does not match its worker")
            vlan = _integer(row.get("destination_vlan"), "destination_vlan", 4094)
            if vlan not in by_vlan:
                raise ValueError("Observation destination VLAN is outside plan")
            ip = _ip(row.get("destination"))
            subnet = IPv4Interface(by_vlan[vlan]["address"]).network
            if IPv4Address(ip) not in subnet:
                raise ValueError("Observation destination is outside its planned VLAN subnet")
            if (mode == "inventory") != (vlan == planned["vlan"]):
                raise ValueError("Inventory must be local; segmentation must cross VLANs")
            port = _integer(row.get("port"), "port", 65535)
            outcome = _text(row.get("outcome"), "outcome")
            for flag in ("measurement_interference", "resource_exhaustion"):
                if type(row.get(flag, False)) is not bool:
                    raise ValueError(f"{flag} must be a boolean")
            if row.get("protocol") != "tcp" or outcome not in OUTCOMES - {"not_observed"}:
                raise ValueError("Only scanner TCP observations with known outcomes are supported")
            duration = row.get("duration_ms")
            if duration is not None and (type(duration) not in (int, float) or not math.isfinite(duration) or duration < 0):
                raise ValueError("duration_ms must be a finite nonnegative number")
            for key in ("observed_at", "error"):
                if row.get(key) is not None:
                    _text(row[key], key)
            key = (name, vlan, ip, port)
            if key in seen_rows:
                raise ValueError(f"Duplicate {mode} observation: {key}")
            seen_rows.add(key)
            rows.append(row)
    return rows


def compare(plan: dict[str, Any], inventory: list[dict[str, Any]],
            segmentation: list[dict[str, Any]], *, intent: ConfigBundle | None = None,
            mutation_id: str | None = None) -> VerificationReport:
    """Verify scanner v1 artifacts without running probes or changing the baseline.

    Missing planned probes become inconclusive records. Targets include declared
    TCP services plus successful local discoveries, matching scanner planning.
    Supply the original intent bundle for independent hash/policy validation.
    """
    sources, by_vlan, targets = _validate_plan(plan, intent)
    if mutation_id is not None:
        _text(mutation_id, "mutation_id")
    errors = []
    local = _observations(inventory, "inventory", sources, by_vlan, errors)
    remote = _observations(segmentation, "segmentation", sources, by_vlan, errors)
    gateways = {source["gateway"] for source in sources.values()}
    observer_ips = {str(IPv4Interface(source["address"]).ip) for source in sources.values()}
    excluded = gateways | observer_ips
    if any(ip in excluded for _, ip in targets):
        raise ValueError("Declared targets must exclude router gateways and observer addresses")
    healthy = set()
    for row in local:
        if row["outcome"] == "connected" and row["destination"] not in excluded:
            key = (row["destination_vlan"], row["destination"])
            healthy.add((*key, row["port"]))
            targets.setdefault(key, set()).add(row["port"])
    expected_probes = {}
    for name, source in sources.items():
        for (vlan, ip), ports in targets.items():
            if vlan != source["vlan"]:
                for port in ports:
                    expected_probes[(name, vlan, ip, port)] = None
    for row in remote:
        key = (row["source"], row["destination_vlan"], row["destination"], row["port"])
        if key not in expected_probes:
            raise ValueError(f"Segmentation observation is outside planned/discovered targets: {key}")
        expected_probes[key] = row
    records = []
    for (name, vlan, ip, port), row in sorted(expected_probes.items()):
        source_vlan = sources[name]["vlan"]
        expected = expected_action(plan["policy"], source_vlan, vlan, port)
        local_ok = (vlan, ip, port) in healthy
        outcome = row["outcome"] if row else "not_observed"
        interference = bool(row and (row.get("measurement_interference") or row.get("resource_exhaustion")))
        classification = classify(expected, outcome, local_ok, interference)
        records.append(ProbeResult(
            name, source_vlan, ip, vlan, "tcp", port, expected, outcome, local_ok,
            **asdict(classification),
            observed_at=row.get("observed_at") if row else None,
            duration_ms=row.get("duration_ms") if row else None,
            error=row.get("error") if row else None,
        ))
    limitations = [
        "Scope is NEW IPv4 TCP connections from dedicated observer addresses; named-host exceptions are not exercised.",
        "Router INPUT, same-VLAN forwarding, UDP, ICMP, IPv6, and established connections are not scored.",
        "Failed connections do not identify a firewall as the cause; local health checks are not continuous.",
        "Coverage is relative to the supplied plan and discovered services, not the entire network.",
        "A mutation ID is a label, not evidence that a mutation was applied or caused a finding.",
    ]
    if intent is None:
        limitations.append("Expectations use the saved plan; no independent baseline directory was supplied.")
    return VerificationReport(
        plan["baseline_hash"], plan.get("scope", "Dedicated observer IPv4 TCP"),
        records, calculate_metrics(records), errors, limitations, mutation_id,
    )
