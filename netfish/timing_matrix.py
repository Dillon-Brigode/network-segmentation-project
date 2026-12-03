"""Select and activate representative frozen Mininet campaign cases for timing."""

import asyncio
from collections import Counter, defaultdict
import csv
from dataclasses import dataclass
from ipaddress import IPv4Interface
import json
from pathlib import Path
import shlex
import time
import uuid

from permutation_engine import ConfigBundle, Mutation
from permutation_engine.rules import RULES
from verifier.unifi_lab import classify_check
from verifier.v3_campaign import verify

from .campaign import read
from .campaign_runtime import CampaignScenario, bind_plan, serve_declared
from .fixtures import digest, write_json
from .runtime import SetupError, lab_session
from .scanner.engine import run as scan
from .scanner.model import validate
from .timing_fixtures import RULES as FIXED_RULES, make_fixture


MATRIX_RULES = tuple(rule.name for rule in RULES)


@dataclass(frozen=True)
class CampaignCase:
    rule: str
    config: str
    baseline: ConfigBundle
    mutant: ConfigBundle
    mutation: Mutation
    spec: dict
    plan: dict
    label: dict
    target: dict
    settings: dict

    @property
    def protocol(self):
        return all(op["path"].startswith("/protocol_services/") for op in self.mutation.operations)


def scoped_plan(plan, target, baseline):
    checks = {row["id"]: row for row in plan["checks"]}
    witness = checks[target]
    if witness["kind"] == "tcp" and not witness["expect"] and not witness.get("identity"):
        hosts = [node["name"] for node in baseline.network["nodes"] if node["type"] == "host"
                 and str(IPv4Interface(node["ip"]).ip) == witness["host"]
                 and any(service.get("protocol", "tcp") == "tcp" and service.get("port") == witness["port"]
                         for service in node.get("services", []))]
        if len(hosts) != 1:
            raise ValueError(f"Cannot identify the timing listener for {target}")
        checks[target] = {**witness, "identity": "declared-" + hosts[0]}
    keep = {target}
    pending = list(checks[target]["controls"])
    while pending:
        name = pending.pop()
        if name not in keep:
            keep.add(name)
            pending.extend(checks[name]["controls"])
    selected = [checks[row["id"]] for row in plan["checks"] if row["id"] in keep]
    return validate({**plan, "checks": selected})


def load_case(source, manifest, item):
    name = item["case_id"]
    context = source / "baselines" / item["context"]
    hashes = manifest["contexts"][item["context"]]
    baseline = ConfigBundle.load(context / "bundle")
    mutant = ConfigBundle.load(source / "mutants" / name)
    mutation = Mutation.from_dict(item["mutation"])
    spec = read(context / "experiment.json")
    plan = read(context / "scanner-intent.json")
    label = read(source / "labels" / (name + ".json"))
    if (baseline.baseline_hash() != hashes["bundle_hash"] or mutant.baseline_hash() != name
            or mutation.apply(baseline).baseline_hash() != name or digest(spec) != hashes["spec_hash"]
            or digest(plan) != hashes["intent_hash"] or digest(label) != item["label_hash"]):
        raise ValueError(f"Frozen campaign input changed for {name}")
    check_id = min(row["source"] for row in label["expected_violations"])
    target = next(row for row in label["expected_violations"] if row["source"] == check_id)
    scoped = {**label, "scope_checks": [check_id], "expected_violations": [target], "expected_inconclusive": []}
    return CampaignCase(item["rule"], item["config"], baseline, mutant, mutation, spec,
                        scoped_plan(plan, check_id, baseline), scoped, target, manifest["settings"])


def select_cases(source, rules):
    """Use previously complete fixture witnesses and preserve each selected mutation exactly."""
    original = read(source / "manifest.json")
    evaluation = read(source / "summary.json")["evaluation"]
    with (source / evaluation / "cases.csv").open(newline="") as stream:
        complete = {row["case_id"] for row in csv.DictReader(stream)
                    if row["outcome"] == "detected" and row["evidence_complete"] == "True"}
    candidates = defaultdict(list)
    for item in original["selected"]:
        if item["case_id"] in complete:
            candidates[item["rule"]].append(item)
    configs = Counter()
    chosen_cases = {}
    # Keep a rule's representative stable when retrying only some classes.
    for rule in MATRIX_RULES:
        choices = candidates[rule]
        if rule not in FIXED_RULES and choices:
            chosen = min(choices, key=lambda row: (not row["anchor"], configs[row["config"]], row["case_id"]))
            chosen_cases[rule] = chosen
            configs[chosen["config"]] += 1
    fixtures = []
    for rule in rules:
        if rule not in MATRIX_RULES:
            raise ValueError(f"Unknown mutation class {rule}")
        if rule in FIXED_RULES:
            fixtures.append(make_fixture(rule))
            continue
        if rule not in chosen_cases:
            raise ValueError(f"No case with complete historical detection evidence for {rule}")
        fixtures.append(load_case(source, original, chosen_cases[rule]))
    return fixtures


def observed_address(runtime, node, interface):
    rows = json.loads(runtime.command(node, ["ip", "-j", "-4", "address", "show", "dev", interface]))
    return {IPv4Interface(f"{entry['local']}/{entry['prefixlen']}")
            for row in rows for entry in row["addr_info"]}


def replace_address(runtime, node, interface, before, after):
    current = observed_address(runtime, node, interface)
    if IPv4Interface(after) in current:
        return
    if IPv4Interface(before) in current:
        runtime.command(node, ["ip", "-4", "address", "del", before, "dev", interface])
    runtime.command(node, ["ip", "-4", "address", "add", after, "dev", interface])
    if IPv4Interface(after) not in observed_address(runtime, node, interface):
        raise SetupError(f"Address transition did not install {after} on {interface}")


def set_compiled_policy(runtime, bundle, folder):
    _, commands = runtime.dependencies.compile_policy(bundle.network, bundle.links, bundle.policy)
    # The owned router starts with the compiled chain and forwarding hooks.
    # For the disabled state the empty chain returns to the normal FORWARD policy.
    lines = [shlex.join(command[2:]) for command in commands if command[2:4] == ["-A", "NETFISH_VLAN"]]
    if not lines and "-P FORWARD ACCEPT" not in runtime.command(
            runtime.router, ["iptables", "-w", "-S", "FORWARD"]).splitlines():
        raise SetupError("The disabled firewall fixture requires the router's clean forwarding policy")
    table = folder / "filter.restore"
    table.write_text("\n".join(["*filter", "-F NETFISH_VLAN", *lines, "COMMIT", ""]))
    restore = runtime.firewall_backend + "-restore"
    runtime.command(runtime.router, [restore, "--wait", "4", "--noflush", table])
    installed = runtime.command(runtime.router, ["iptables", "-w", "-S", "NETFISH_VLAN"])
    if sum(line.startswith("-A NETFISH_VLAN ") for line in installed.splitlines()) != len(lines):
        raise SetupError("Installed firewall chain differs from the compiled rule count")
    (folder / "filter-installed.txt").write_text(installed)


def set_case(runtime, case, enabled, folder):
    before, after = (case.baseline, case.mutant) if enabled else (case.mutant, case.baseline)
    operations = case.mutation.operations
    if all(op["file"] == "policies.json" for op in operations):
        set_compiled_policy(runtime, after, folder)
        return
    operation, = operations
    parts = operation["path"].split("/")[1:]
    if operation["file"] == "links.json" and parts[0] == "links":
        old, new = (bundle.links["links"][int(parts[1])] for bundle in (before, after))
        field = parts[2]
        side = field.split("_", 1)[0]
        node, interface = new[side], new[f"{side}_interface"]
        if field.endswith("_switch_port"):
            port = new[field]
            access = port["mode"] == "access"
            settings = [f"tag={port['vlan']}", "trunks=[]"] if access else [
                "tag=[]", "trunks=" + ",".join(map(str, port["allowed_vlans"]))]
            runtime.command(node, ["ovs-vsctl", "--timeout=4", "set", "Port", interface,
                                   f"vlan_mode={port['mode']}", *settings])
            installed = runtime.command(node, ["ovs-vsctl", "--timeout=4", "get", "Port", interface,
                                               "vlan_mode", "tag", "trunks"])
            mode, tag, trunks = installed.splitlines()
            observed = (mode.strip('"'), json.loads(tag), json.loads(trunks))
            expected = ("access", port["vlan"], []) if access else ("trunk", [], sorted(port["allowed_vlans"]))
            # OVS renders singleton sets as scalars.
            if type(observed[2]) is int:
                observed = (*observed[:2], [observed[2]])
            if observed != expected:
                raise SetupError(f"Installed switch-port settings differ from the selected state on {interface}")
            (folder / "port-installed.txt").write_text(installed)
        elif field.endswith("_vlan_interfaces") and parts[4] == "ip":
            old_vlan, new_vlan = (link[field][int(parts[3])] for link in (old, new))
            replace_address(runtime, node, f"{interface}.{new_vlan['vlan']}", old_vlan["ip"], new_vlan["ip"])
        else:
            raise SetupError(f"Unsupported timing transition at {operation['path']}")
    elif operation["file"] == "network.json" and parts[0] == "nodes":
        old, new = (bundle.network["nodes"][int(parts[1])] for bundle in (before, after))
        node = new["name"]
        if parts[2] == "default_route":
            route = new["default_route"].split()
            runtime.command(node, ["ip", "-4", "route", "replace", "default", *route])
            installed = runtime.command(node, ["ip", "-4", "route", "show", "default"])
            if not any(line.split()[:3] == ["default", *route[:2]] for line in installed.splitlines()):
                raise SetupError(f"Default route transition did not install {new['default_route']}")
            (folder / "route-installed.txt").write_text(installed)
        elif parts[2] == "ip":
            (interface,) = {link[f"{side}_interface"] for link in after.links["links"]
                            for side in ("node1", "node2") if link[side] == node}
            replace_address(runtime, node, interface, old["ip"], new["ip"])
            # Removing the old connected address can remove the owned host's default route.
            runtime.command(node, ["ip", "-4", "route", "replace", "default", *new["default_route"].split()])
        else:
            raise SetupError(f"Unsupported timing transition at {operation['path']}")
    else:
        raise SetupError(f"Unsupported timing transition at {operation['path']}")
    # Clear only the owned Mininet hosts' neighboring state after a topology
    # or address change so each timed scan exercises the installed state.
    for item in after.network["nodes"]:
        if item["type"] in ("host", "router"):
            runtime.command(item["name"], ["ip", "-4", "neigh", "flush", "all"])


def measure_phase(case, runtime, plan, folder, attempts, interval, timing, activation=None):
    target = case.target["source"]
    check = next(row for row in plan["checks"] if row["id"] == target)
    clean = "expected_reachability" if check["expect"] else "consistent_with_deny"
    expected = case.target["verdict"] if activation else clean
    results = {"status": "inconclusive", "attempts": []}
    for number in range(1, attempts + 1):
        directory = folder / f"attempt-{number:02}"
        scanned = asyncio.run(scan(plan, directory / "scanner", shared_budget=runtime.budget))
        if scanned["status"] == "interrupted":
            raise KeyboardInterrupt
        verified = verify(case.label, case.plan, directory / "scanner")
        write_json(directory / "verification.json", verified)
        published = time.monotonic()
        verdict = verified["report"]["records"][0]["verdict"]
        observed = {row["id"]: row for row in scanned["observations"]}
        controls_ok = all(observed.get(row["id"], {}).get("status") == "pass"
                          for row in plan["checks"] if row["id"] != target)
        evidence_ok = not verified["report"]["errors"] and controls_ok
        results["attempts"].append({"number": number, "verdict": verdict, "positive_controls_passed": controls_ok,
                                    "evidence_complete": evidence_ok})
        if evidence_ok and verdict == expected:
            if activation is None:
                results["status"] = "confirmed"
                return results
            probe = read(directory / "scanner" / "checks" / f"{target}.json")
            if case.rule == "HAIRPIN_WRONG_BACKEND" and (probe["evidence"].get("backend") or {}).get("identity") != "alternate":
                results["status"] = "unexpected_finding"
                return results
            if not case.protocol and check["kind"] == "tcp" and verdict == "unexpected_reachability":
                witness, _, _ = classify_check(plan, {**check, "expect": True}, probe["evidence"], controls_ok)
                if witness != "expected_reachability":
                    results["status"] = "unexpected_finding"
                    return results
            results.update(status="detected", timing=timing(activation, probe, published), alert_attempt=number)
            return results
        if verdict.startswith("unexpected_") and verdict != expected:
            results["status"] = "unexpected_finding"
            return results
        if number < attempts:
            runtime.wait(interval)
    if activation and all(row["verdict"] == clean and row["evidence_complete"] for row in results["attempts"]):
        results["status"] = "missed"
    return results


def run_case(case, folder, attempts, interval, record, timing):
    case.baseline.write(folder / "fixture")
    case.mutant.write(folder / "mutant")
    settings = case.settings
    family = case.spec["recipe"]["family"]
    fixture_tcp = case.target["source"].startswith("protocol.") and family == "firewall"
    with lab_session(case.baseline, folder / "runtime", min_free_mib=settings["min_free_mib"],
                     maximum=8, rate=25, wan=family in ("upnp", "nat"),
                     firewall_backend=case.spec["firewall_backend"]) as runtime:
        scenario = CampaignScenario(runtime, folder, case.spec, settings["window_seconds"], settings["settle_seconds"])
        scenario.stage = "baseline"
        if case.protocol or fixture_tcp:
            scenario.prepare()
        if not case.protocol:
            serve_declared(runtime, case.baseline)

        def phase(stage, mark=None):
            destination = folder / stage
            destination.mkdir(exist_ok=True)
            scenario.stage, scenario.nonce = stage, "nf3-" + uuid.uuid4().hex[:16]
            if case.protocol:
                scenario.configure(stage)
            elif stage != "baseline":
                set_case(runtime, case, stage == "fault", destination)
            if mark is not None:
                mark["confirmed_monotonic"] = time.monotonic()
                write_json(folder / "activation.json", mark)
            plan = bind_plan(case.plan, runtime, case.spec, scenario.nonce)
            return measure_phase(case, runtime, plan, destination, attempts, interval, timing, mark)

        record["baseline"] = phase("baseline")
        if record["baseline"]["status"] != "confirmed":
            record["status"] = "baseline_failed"
            return
        try:
            record["fault"] = phase("fault", {"started_monotonic": time.monotonic()})
        finally:
            record["restored"] = phase("restored")
        record["status"] = record["fault"]["status"] if record["restored"]["status"] == "confirmed" else "restoration_failed"
