"""Prepare or run ten protocol-fixture experiments on the three core testbeds."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import importlib.util
import math
import os
from pathlib import Path
import shutil
import subprocess

from permutation_engine import ConfigBundle
from .catalog import RECIPES, select_configs, select_recipes
from .compat import ROOT, graceful_signals
from .fixtures import prepare_case, write_json
from .runtime import lab_session
from .scenarios import Scenario

COMMON_TOOLS = ("ip", "ovs-vsctl", "iptables", "iptables-save", "mnexec")


def now():
    return datetime.now(timezone.utc).isoformat()


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("Use a positive integer")
    return number


def bounded_seconds(low, high):
    def parse(value):
        number = float(value)
        if not math.isfinite(number) or not low <= number <= high:
            raise argparse.ArgumentTypeError(f"Use {low}..{high} finite seconds")
        return number
    return parse


def scanner_preflight(report):
    """Additional prerequisite only for the optional namespace scanner bridge."""
    program = shutil.which("nsenter")
    report["scanner"] = {"namespace_program": program, "ready": bool(program)}
    if not program:
        for item in report["recipes"].values():
            item["ready"] = False
            item["reasons"].append("Missing program for scanner v3: nsenter")
        report["ready"] = False
    return report


def doctor(recipes):
    tools = sorted(set(COMMON_TOOLS).union(*(recipe.prerequisites for recipe in recipes)))
    programs = {name: shutil.which(name) for name in tools}
    common = []
    if os.geteuid() != 0:
        common.append("Root privileges are required for Mininet and namespace-local configuration")
    if importlib.util.find_spec("mininet") is None:
        common.append("Mininet is not importable by this Python")
    for name in COMMON_TOOLS:
        if not programs[name]:
            common.append(f"Missing program: {name}")
    ovs = {"reachable": False}
    if programs.get("ovs-vsctl"):
        try:
            result = subprocess.run([programs["ovs-vsctl"], "--timeout=2", "list-br"],
                                    capture_output=True, text=True, timeout=3)
            ovs.update(reachable=result.returncode == 0, detail=result.stderr.strip(), bridges=result.stdout.split())
        except (OSError, subprocess.SubprocessError) as exc:
            ovs["detail"] = str(exc)
    if not ovs["reachable"]:
        common.append("Open vSwitch database is not reachable by this user")
    items = {}
    for recipe in recipes:
        reasons = list(common)
        reasons.extend(f"Missing program: {name}" for name in recipe.prerequisites if not programs[name])
        if recipe.family == "mdns" and not Path("/etc/avahi/services").is_dir():
            reasons.append("Installed Avahi /etc/avahi/services directory is required for private mounts")
        items[recipe.id] = {"ready": not reasons, "reasons": reasons,
                            "feature_checks": "Daemon options, kernel multicast and OVS capabilities are checked during setup"}
    return {"checked_at": now(), "programs": programs, "ovs": ovs, "recipes": items,
            "ready": all(item["ready"] for item in items.values())}


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="list the ten fixed experiment recipes")
    for command in ("doctor", "plan", "run"):
        child = sub.add_parser(command)
        child.add_argument("config", nargs="?", default="standard", choices=("small", "medium", "large", "standard"))
        child.add_argument("--fault", action="append", help="repeat to select fixed fault IDs; default all ten")
        if command != "doctor":
            child.add_argument("-o", "--output", type=Path, required=True, help="new or empty evidence directory")
        if command in ("doctor", "run"):
            child.add_argument("--scan", action="store_true", help="include independent scanner v3 prerequisites/phase validation")
        if command == "run":
            child.add_argument("--min-free-mib", type=positive, default=2048)
            child.add_argument("--max-concurrent-probes", type=positive, default=500)
            child.add_argument("--max-new-connections-per-second", type=bounded_seconds(.01, 100000), default=100)
            child.add_argument("--window-seconds", type=bounded_seconds(.5, 60), default=3)
            child.add_argument("--settle-seconds", type=bounded_seconds(0, 10), default=1)
    return cli


def save_summary(output, summary):
    summary["counts"] = dict(Counter(case["status"] for case in summary["cases"]))
    write_json(output / "summary.json", summary)


def prepare(args, configs, recipes):
    output = args.output.resolve()
    config_root = (ROOT / "networks").resolve()
    if output == config_root or config_root in output.parents or output in config_root.parents:
        raise ValueError("Evidence output must be separate from the base configuration tree")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("Use a new or empty output directory; existing evidence is preserved")
    summary = {"format_version": 3, "kind": "fixed_protocol_fixture_tests", "started_at": now(),
               "completed_at": None, "status": "prepared", "cases": [],
               "scope": "Small, medium and large base topologies; faults are permutation-engine mutations; optional independent scanner; no super-large or verifier integration",
               "scanner_enabled": getattr(args, "scan", False),
               "settings": {key: getattr(args, key) for key in ("min_free_mib", "max_concurrent_probes",
                            "max_new_connections_per_second", "window_seconds", "settle_seconds") if hasattr(args, key)}}
    for config in configs:
        for recipe in recipes:
            folder, spec = prepare_case(output, config, recipe)
            summary["cases"].append({"config": config, "fault": recipe.id, "family": recipe.family,
                                     "directory": str(folder), "experiment_hash": spec["experiment_hash"],
                                     "status": "prepared"})
    save_summary(output, summary)
    return output, summary


def execute_case(case, args):
    import json
    folder = Path(case["directory"])
    spec = json.loads((folder / "experiment.json").read_text())
    case.update(status="running", started_at=now(), phases=[])
    try:
        with lab_session(ConfigBundle.load(folder / "fixture"), folder / "runtime", args.min_free_mib,
                         args.max_concurrent_probes, args.max_new_connections_per_second,
                         wan=case["family"] in ("upnp", "nat"),
                         firewall_backend=spec.get("firewall_backend", "iptables")) as runtime:
            scenario = Scenario(runtime, folder, spec, args.window_seconds, args.settle_seconds)
            scenario.prepare()
            for phase in ("baseline", "fault", "restored"):
                result = scenario.phase(phase)
                entry = {"phase": phase, "passed": result["passed"]}
                if getattr(args, "scan", False):
                    from .scanner.fixture import scan_scenario
                    entry["scanner"] = scan_scenario(scenario)
                    entry["scanner_expected_exit"] = 1 if phase == "fault" else 0
                    entry["scanner_validated"] = entry["scanner"]["exit_code"] == entry["scanner_expected_exit"]
                case["phases"].append(entry)
                if phase == "baseline" and (not result["passed"] or not entry.get("scanner_validated", True)):
                    case["status"] = "baseline_failed"
                    break
            else:
                case["status"] = "passed" if all(item["passed"] and item.get("scanner_validated", True) for item in case["phases"]) else "failed"
    except KeyboardInterrupt:
        case.update(status="interrupted", error="Interrupted; owned cleanup was allowed to unwind")
        raise
    except Exception as exc:
        case.update(status="error", error=f"{type(exc).__name__}: {exc}")
    finally:
        case["completed_at"] = now()
        write_json(folder / "result.json", case)


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "list":
            for recipe in RECIPES:
                print(f"{recipe.id}: {recipe.mechanism}")
            return 0
        recipes, configs = select_recipes(args.fault), select_configs(args.config)
        if args.command == "doctor":
            import json
            report = doctor(recipes)
            if getattr(args, "scan", False):
                scanner_preflight(report)
            print(json.dumps(report, indent=2))
            return 0 if report["ready"] else 2
        output, summary = prepare(args, configs, recipes)
        if args.command == "plan":
            print(f"Prepared {len(summary['cases'])} cases. No network was started. {output / 'summary.json'}")
            return 0
        report = doctor(recipes)
        if getattr(args, "scan", False):
            scanner_preflight(report)
        write_json(output / "preflight.json", report)
        interrupted = False
        try:
            with graceful_signals():
                for case in summary["cases"]:
                    capability = report["recipes"][case["fault"]]
                    if not capability["ready"]:
                        case.update(status="blocked", reasons=capability["reasons"])
                        write_json(Path(case["directory"]) / "result.json", case)
                    else:
                        print(f"Running {case['config']} / {case['fault']}", flush=True)
                        execute_case(case, args)
                    save_summary(output, summary)
                    if case["status"] == "error":
                        # A failed namespace/process cleanup or memory reserve abort stops the suite.
                        lifecycle = Path(case["directory"]) / "runtime/lifecycle.json"
                        import json
                        state = json.loads(lifecycle.read_text()) if lifecycle.is_file() else {}
                        if state.get("stage") != "stopped" or "Low available memory" in case.get("error", ""):
                            break
        except KeyboardInterrupt:
            interrupted = True
        finally:
            incomplete = any(case["status"] in ("blocked", "prepared", "error") for case in summary["cases"])
            summary.update(status="interrupted" if interrupted else "incomplete" if incomplete else "completed", completed_at=now())
            save_summary(output, summary)
        counts = summary["counts"]
        print(f"Fixture results: {counts}. {output / 'summary.json'}")
        if interrupted:
            return 130
        if any(case["status"] in ("blocked", "prepared", "error") for case in summary["cases"]):
            return 2
        return 0 if all(case["status"] == "passed" for case in summary["cases"]) else 1
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"v3: {exc}", file=__import__("sys").stderr)
        return 2
