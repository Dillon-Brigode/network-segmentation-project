"""Run frozen campaign inputs through the existing Mininet runtime and scanner v3."""
import asyncio
import copy
from ipaddress import IPv4Interface
import json
from pathlib import Path
import time
import uuid

from permutation_engine import ConfigBundle, SemanticModel
from .catalog import ADMIN_PORT, APP_PORT
from .fixtures import write_json
from .runtime import SetupError, lab_session
from .scenarios import Scenario
from .scanner.engine import run as scan
from .scanner.fixture import fixture_plan
from .scanner.importer import from_config
from .scanner.model import validate


def prefixed(plan, prefix):
    plan = copy.deepcopy(plan)
    plan["endpoints"] = {prefix + name: endpoint for name, endpoint in plan["endpoints"].items()}
    for check in plan["checks"]:
        check["id"] = prefix + check["id"]
        check["controls"] = [prefix + control for control in check["controls"]]
        for key in ("source", "sender", "member", "excluded", "witness"):
            if key in check:
                check[key] = prefix + check[key]
    return plan


def desired_plan(bundle_directory, spec, settings):
    bundle = ConfigBundle.load(bundle_directory)
    inventory = {n["name"]: {"kind": "pid", "pid": 1} for n in bundle.network["nodes"] if n["type"] == "host"}
    generic = from_config(bundle_directory, inventory)
    # Runtime recipes enforce their own rules on these ports. Their explicit
    # protocol checks carry the desired identity/scope instead of a generic rule.
    generic["checks"] = [c for c in generic["checks"] if c["port"] not in (APP_PORT, ADMIN_PORT)]
    generic = prefixed(generic, "tcp.")
    # Endpoint names have a separate namespace from check IDs.
    generic["endpoints"] = {"host." + n.removeprefix("tcp."): ep for n, ep in generic["endpoints"].items()}
    for check in generic["checks"]:
        check["source"] = "host." + check["source"].removeprefix("tcp.")
    transports = {role: {"kind": "pid", "pid": 1} for role in spec["roles"]}
    if spec["recipe"]["family"] == "upnp":
        transports["wan"] = {"kind": "pid", "pid": 1}
    specific = prefixed(fixture_plan(spec, transports, "campaign-placeholder", settings["window_seconds"]), "protocol.")
    specific["endpoints"] = {"fixture." + n.removeprefix("protocol."): ep for n, ep in specific["endpoints"].items()}
    for check in specific["checks"]:
        for key in ("source", "sender", "member", "excluded", "witness"):
            if key in check:
                check[key] = "fixture." + check[key].removeprefix("protocol.")
    return validate({"schema": "netfish.scanner/v3", "endpoints": {**generic["endpoints"], **specific["endpoints"]},
        "checks": generic["checks"] + specific["checks"],
        "settings": {k: settings[k] for k in ("max_concurrent_probes", "max_new_connections_per_second", "workers", "min_free_mib")},
        "origin": {"baseline_hash": bundle.baseline_hash(), "role_hosts": {role: item["name"] for role, item in spec["roles"].items()},
                   "scope": "All declared non-fixture TCP services from actual endpoints, plus explicit protocol checks"}})


def bind_plan(frozen, runtime, spec, nonce):
    plan = copy.deepcopy(frozen)
    for name, endpoint in plan["endpoints"].items():
        if name.startswith("host."):
            node = name.removeprefix("host.")
        else:
            role = name.removeprefix("fixture.")
            node = "v3wan" if role == "wan" else spec["roles"][role]["name"]
        endpoint["transport"] = {"kind": "pid", "pid": runtime.nodes[node].pid}
    for check in plan["checks"]:
        if check["kind"] == "mdns":
            check["instance"] = check["instance"].replace("campaign-placeholder", nonce)
    return validate(plan)


class CampaignScenario(Scenario):
    def helper_gateway(self, role):
        """Bind helpers to the installed bundle without changing desired intent."""
        interface = self.roles[role]["router_interface"]
        for ref in SemanticModel.build(self.bundle(self.stage)).router_vlans:
            if ref.router_name == self.runtime.router and f"{ref.interface}.{ref.vlan}" == interface:
                return str(IPv4Interface(ref.ip).ip)
        raise SetupError(f"No installed router address for {role} on {interface}")

    def configure(self, stage):
        if self.recipe["family"] == "firewall":
            # This lab was built from the complete selected bundle, including
            # its policy. Do not reapply rules or assume opt-in chains exist.
            (self.folder / stage).mkdir(exist_ok=True)
            self.runtime.wait(max(.1, self.settle))
        else:
            super().configure(stage)


def serve_declared(runtime, bundle):
    for node in bundle.network["nodes"]:
        if node["type"] != "host":
            continue
        ports = sorted({s["port"] for s in node.get("services", [])
                        if s.get("protocol", "tcp") == "tcp" and s["port"] not in (APP_PORT, ADMIN_PORT)})
        if ports:
            runtime.serve({"name": node["name"], "ip": str(IPv4Interface(node["ip"]).ip)}, ports, "declared-" + node["name"])


def execute(context, mutant_directory, output, settings, fault=True):
    """A fresh lab enforces topology/address/policy changes, not just runtime rules."""
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    baseline = ConfigBundle.load(context / "bundle")
    mutant = ConfigBundle.load(mutant_directory)
    baseline.write(output / "fixture")
    mutant.write(output / "mutant")
    spec = json.loads((context / "experiment.json").read_text())
    frozen = json.loads((context / "scanner-intent.json").read_text())
    phase = "fault" if fault else "baseline"
    started = time.monotonic()
    with lab_session(mutant, output / "runtime", settings["min_free_mib"], settings["max_concurrent_probes"],
                     settings["max_new_connections_per_second"], wan=spec["recipe"]["family"] in ("upnp", "nat"),
                     firewall_backend=spec["firewall_backend"]) as runtime:
        scenario = CampaignScenario(runtime, output, spec, settings["window_seconds"], settings["settle_seconds"])
        scenario.stage, scenario.nonce = phase, "nf3-" + uuid.uuid4().hex[:16]
        scenario.prepare()
        serve_declared(runtime, mutant)
        scenario.configure(phase)
        write_json(output / "activation.json", {"ready_monotonic": time.monotonic(), "phase": phase,
                   "bundle_hash": mutant.baseline_hash(), "note": "Readiness after a fresh build, not fault-injection time"})
        plan = bind_plan(frozen, runtime, spec, scenario.nonce)
        result = asyncio.run(scan(plan, output / "scanner", shared_budget=runtime.budget))
        write_json(output / "installed.json", scenario.snapshot())
    write_json(output / "trial.json", {"elapsed_seconds": round(time.monotonic() - started, 3),
               "scanner_status": result["status"], "scanner_counts": result["counts"]})
    return result
