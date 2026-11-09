#!/usr/bin/env python3
"""V2 batch orchestration using async VLAN probes, the engine, and verifier."""
from __future__ import annotations

import argparse
from collections import Counter
import copy
from contextlib import redirect_stderr, redirect_stdout
import csv
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scanner_1.0"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from permutation_engine import ConfigBundle, PermutationEngine
from permutation_engine.rules import RULES
from planning_v2 import make_plan
from verifier.compare import expected_action
from verifier.experiment import run_experiment
from runtime_v2 import (DEFAULT_MAX_LIVE_HOSTS, DEFAULT_MIN_FREE_MIB, DEFAULT_WORKERS,
                        graceful_signals, validate_host_budget, worker_count)
from progress_v2 import LiveProgress
from budget_v2 import add_probe_arguments, probe_settings

CLEANUP_GRACE_SECONDS = 120


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n")


def integers(value):
    try:
        return [int(item) for item in value.split(",")]
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Use comma-separated VLAN IDs") from exc


def positive(value):
    result = int(value)
    if result <= 0:
        raise argparse.ArgumentTypeError("Use a positive integer")
    return result


def parser():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("mode", choices=("smoke", "batch"))
    cli.add_argument("config_dir", type=Path,
                     help="configuration directory; standard = first three configs; all = all four")
    cli.add_argument("-o", "--output", type=Path, required=True,
                     help="new or empty directory outside the input configuration")
    cli.add_argument("--dry-run", action="store_true", help="prepare configs without starting Mininet")
    cli.add_argument("--rule", action="append", help="batch only; repeat to select mutation rules")
    cli.add_argument("--max-per-rule", type=positive,
                     help="batch only; bound each rule's cases (default 1 for configs over 256 hosts)")
    cli.add_argument("--limit", type=positive, help="batch only; bound total mutation cases")
    cli.add_argument("--vlans", type=integers, help="selected VLANs, e.g. 30,40")
    cli.add_argument("--observer-switch")
    cli.add_argument("--timeout", type=float, default=0.75, help="TCP connection timeout, seconds")
    cli.add_argument("--interval", type=float, default=0.05, help="minimum time between starts in one VLAN, seconds")
    cli.add_argument("--workers", type=worker_count, default=DEFAULT_WORKERS,
                     help="concurrent VLAN workers (1..16; default 4); networks remain sequential")
    add_probe_arguments(cli)
    cli.add_argument("--max-live-hosts", type=positive, default=DEFAULT_MAX_LIVE_HOSTS,
                     help="maximum endpoint hosts in one live build; default 256, independent of probe scope")
    cli.add_argument("--min-free-mib", type=positive, default=DEFAULT_MIN_FREE_MIB,
                     help="available guest RAM reserve during construction and probing; default 2048 MiB")
    return cli


def cells(plan):
    for source in plan["sources"]:
        for target in plan["targets"]:
            if source["vlan"] != target["vlan"]:
                for port in target["tcp_ports"]:
                    yield source["vlan"], target["vlan"], target["ip"], port


def smoke_expectations(plan, mutated_policy):
    """Ground truth for the controlled default-policy change, not arbitrary faults."""
    expected = []
    for source, destination_vlan, ip, port in cells(plan):
        before = expected_action(plan["policy"], source, destination_vlan, port)
        after = expected_action(mutated_policy, source, destination_vlan, port)
        if before != after:
            expected.append({"source_vlan": source, "destination": ip, "port": port,
                             "verdict": "unexpected_reachability" if after == "allow"
                             else "unexpected_unreachability"})
    return expected


# The v2 batch observes only cross-VLAN TCP reachability. Protocol-service rules
# (mDNS, UPnP, multicast, NAT reflection) change daemons this runner never
# starts, so their mutants would score as "no effect". They run under v3.
TCP_BATCH_CATEGORIES = frozenset({"firewall", "layer2", "layer3"})


def batch_rules(requested):
    """Rule names the TCP batch may generate; protocol-service rules are refused."""
    supported = [rule.name for rule in RULES if rule.category in TCP_BATCH_CATEGORIES]
    if not requested:
        return supported
    unsupported = sorted(set(requested) - set(supported) & {rule.name for rule in RULES})
    if unsupported:
        raise ValueError("The v2 TCP batch does not observe protocol-service rules: "
                         + ", ".join(unsupported) + "; run them with python3 -m v3")
    return list(requested)


def prepare(args):
    source, output = args.config_dir.resolve(), args.output.resolve()
    if source == output or source in output.parents or output in source.parents:
        raise ValueError("Output and input configuration directories must not overlap")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("Use a new or empty output directory; existing results are preserved")
    if args.mode == "smoke" and (args.rule or args.max_per_rule or args.limit):
        raise ValueError("Smoke runs exactly one DEFAULT_ACTION_FLIP; use batch for rule/limit options")
    if not 0.05 <= args.timeout <= 10 or not 0 <= args.interval <= 1:
        raise ValueError("Use timeout 0.05..10 seconds and interval 0..1 seconds")

    # Validate topology and scope before writing files or touching network resources.
    engine = PermutationEngine.from_directory(source)
    plan = make_plan(source, args.vlans, args.observer_switch)
    if not list(cells(plan)):
        raise ValueError("No scored cross-VLAN TCP scope; select at least two VLANs with TCP services")
    per_rule = 1 if args.mode == "smoke" else args.max_per_rule
    runtime_hosts = sum(node["type"] == "host" for node in engine.baseline.network["nodes"])
    large_default = args.mode == "batch" and runtime_hosts > 256 and not (per_rule or args.limit)
    if large_default:
        per_rule = 1
        print("Large configuration: generating one case per applicable rule; "
              "use --max-per-rule or --limit to expand explicitly", flush=True)
    if args.limit:
        per_rule = min(per_rule or args.limit, args.limit)
    manifest = engine.generate(["DEFAULT_ACTION_FLIP"] if args.mode == "smoke" else batch_rules(args.rule), per_rule)
    if args.limit:
        manifest.mutations = manifest.mutations[:args.limit]
    if not manifest.mutations:
        raise ValueError("No applicable mutations for this configuration and rule selection")
    expected = []
    if args.mode == "smoke":
        expected = smoke_expectations(plan, engine.apply(manifest.mutations[0]).policy)
        if not expected:
            raise ValueError("DEFAULT_ACTION_FLIP has no effect in the selected TCP scope; "
                             "use the complete small network or choose a batch rule")

    intent = output / "intent"
    engine.baseline.write(intent)
    plan = make_plan(intent, args.vlans, args.observer_switch)
    write_json(output / "plan.json", plan)
    manifest.write(output / "mutations.json")
    cases = [{"case_id": "baseline", "rule": None, "description": "Unmodified baseline",
              "config_directory": str(intent), "status": "pending"}]
    for mutation in manifest.mutations:
        folder = output / "cases" / mutation.id
        config = folder / "config"
        engine.apply(mutation).write(config)
        write_json(config / "mutation.json", mutation.to_dict())
        cases.append({"case_id": mutation.id, "rule": mutation.rule,
                      "description": mutation.description, "config_directory": str(config),
                      "status": "pending"})
    summary = {"format_version": 2, "mode": args.mode, "dry_run": args.dry_run,
               "phase": "prepared", "started_at": timestamp(), "finished_at": None,
               "source_directory": str(source), "intent_directory": str(intent),
               "baseline_hash": plan["baseline_hash"], "scope": plan["scope"],
               "generation": {"max_per_rule": per_rule, "limit": args.limit,
                              "large_config_default": large_default},
               "runtime_limits": {"max_live_hosts": args.max_live_hosts, "min_free_mib": args.min_free_mib},
               "probe_settings": probe_settings(args),
               "planned_tcp_checks_per_case": sum(1 for _ in cells(plan)),
               "smoke_expected_mismatches": expected, "cases": cases,
               "limitations": [
                   "Only the existing v1 IPv4 TCP observer scope is measured.",
                   "No mismatch observed does not prove that a mutation is ineffective or correctly detected.",
                   "Mutation classes/patches are recorded; detection rates require expected observable effects.",
                   "Elapsed seconds includes setup, probing, teardown, and verification; it is not time-to-detect.",
               ]}
    save_summary(output, summary)
    return summary


def save_summary(output, summary):
    summary["counts"] = dict(Counter(case["status"] for case in summary["cases"]))
    write_json(output / "summary.json", summary)
    metrics = ("total", "evaluated", "missing", "inconclusive", "violations",
               "security_violations", "availability_violations")
    fields = ["case_id", "rule", "status", "scanner_exit_code", "elapsed_seconds", *metrics, "errors"]
    with (output / "summary.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for case in summary["cases"]:
            row = {key: case.get(key) for key in fields}
            row.update({key: case.get("metrics", {}).get(key) for key in metrics})
            row["errors"] = " | ".join(case.get("errors", []))
            writer.writerow(row)


def scan_cli(argv, progress_stream=None):
    """Keep Mininet globals/logging isolated between cases and relay interrupts."""
    command = [sys.executable, "-B", str(Path(__file__).with_name("scanner_v2.py")), *argv]
    progress = LiveProgress(argv[argv.index("-o") + 1], progress_stream) \
        if progress_stream is not None and "-o" in argv else None
    with subprocess.Popen(command, stdout=sys.stdout, stderr=sys.stderr,
                          start_new_session=True) as process:
        try:
            while True:
                if progress is not None:
                    progress.refresh()
                try:
                    code = process.wait(timeout=0.5)
                    if progress is not None:
                        progress.refresh()
                    return code
                except subprocess.TimeoutExpired:
                    continue
        except KeyboardInterrupt:
            # The child has its own session, so it receives exactly this SIGINT.
            # Let v1 unwind its worker and lab context managers before stopping.
            if process.poll() is None:
                try:
                    process.send_signal(signal.SIGINT)
                except ProcessLookupError:
                    pass
            try:
                process.wait(timeout=CLEANUP_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                print(f"Scanner cleanup exceeded {CLEANUP_GRACE_SECONDS} seconds; terminating. Inspect lab resources.",
                      file=sys.stderr)
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            raise


def run_case(args, summary, case, scan_function):
    folder = args.output.resolve() / "cases" / case["case_id"]
    folder.mkdir(parents=True, exist_ok=True)
    scan_output, verification = folder / "scan", folder / "verification"
    argv = ["lab", case["config_directory"], "--intent", summary["intent_directory"],
            "--mode", "both", "--no-arp", "--timeout", str(args.timeout),
            "--interval", str(args.interval), "--max-live-hosts", str(args.max_live_hosts),
            "--min-free-mib", str(args.min_free_mib), "--workers", str(args.workers),
            "--max-concurrent-probes", str(args.max_concurrent_probes),
            "--max-new-connections-per-second", str(args.max_new_connections_per_second),
            "--retries", str(args.retries),
            "-o", str(scan_output)]
    if args.vlans:
        argv.extend(["--vlans", ",".join(map(str, args.vlans))])
    if args.observer_switch:
        argv.extend(["--observer-switch", args.observer_switch])
    case.update(status="running", started_at=timestamp(), errors=[],
                scan_directory=str(scan_output), verification_directory=str(verification),
                scanner_arguments=argv)
    save_summary(args.output.resolve(), summary)
    started = time.monotonic()
    report = None
    try:
        console = sys.stdout
        with (folder / "scanner.log").open("w") as log, redirect_stdout(log), redirect_stderr(log):
            case["scanner_exit_code"] = scan_function(argv, progress_stream=console) \
                if scan_function is scan_cli else scan_function(argv)
        report = run_experiment(scan_output, intent_directory=summary["intent_directory"],
                                mutation_id=case["case_id"] if case["rule"] else None)
        report.write(verification)
        case["metrics"] = report.metrics
        case["errors"].extend(report.errors)
        if case["scanner_exit_code"] != 0:
            case["status"] = "scan_error"
            case["errors"].append(f"Scanner exited {case['scanner_exit_code']}; see scanner.log")
        elif report.errors or report.metrics["inconclusive"] or not report.metrics["total"]:
            case["status"] = "inconclusive"
        elif report.metrics["violations"]:
            case["status"] = "detected" if case["rule"] else "baseline_mismatch"
        else:
            case["status"] = "no_mismatch_observed" if case["rule"] else "clean"
    except KeyboardInterrupt:
        case["status"] = "interrupted"
        case["errors"].append("Interrupted; scanner cleanup was allowed to unwind")
        raise
    except Exception as exc:
        case["status"] = "scan_error" if case.get("scanner_exit_code", 1) != 0 else "verification_error"
        case["errors"].append(f"{type(exc).__name__}: {exc}; see scanner.log")
    finally:
        if case.get("scanner_exit_code", 0) < 0:
            case["stop_batch"] = True
            case["errors"].append("Scanner was killed by a signal; cleanup cannot be assumed. Batch stopped")
        lifecycle = scan_output / "lifecycle.json"
        if lifecycle.is_file():
            try:
                if json.loads(lifecycle.read_text()).get("stage") == "cleanup_failed":
                    case["stop_batch"] = True
                    case["errors"].append("Owned lab cleanup failed; batch stopped")
            except (ValueError, OSError):
                pass
        failure = scan_output / "failure.json"
        if failure.is_file():
            try:
                if "Low available memory" in json.loads(failure.read_text()).get("error", ""):
                    case["stop_batch"] = True
                    case["errors"].append("Memory reserve reached; batch stopped")
            except (ValueError, OSError):
                pass
        case.update(finished_at=timestamp(), elapsed_seconds=round(time.monotonic() - started, 3))
    return report


def mismatch_keys(rows):
    return {(row["source_vlan"], row["destination"], row["port"], row["verdict"])
            for row in rows if row["verdict"] in ("unexpected_reachability", "unexpected_unreachability")}


def run_suite(args, scan_function=None):
    if not args.dry_run and os.geteuid() != 0:
        raise ValueError("Live Mininet tests require root; run with sudo /usr/bin/python3, "
                         "or use --dry-run to prepare without starting a network")
    if args.config_dir in (Path("all"), Path("standard")):
        return run_standard_suite(args, scan_function)
    if not args.dry_run:
        validate_host_budget(ConfigBundle.load(args.config_dir).network, args.max_live_hosts)
    summary = prepare(args)
    output = args.output.resolve()
    if args.dry_run:
        print(f"PREPARED ONLY: baseline + {len(summary['cases']) - 1} mutations; no network was tested")
        print(f"Summary: {output / 'summary.json'}")
        return 0
    scanner = scan_function if scan_function is not None else scan_cli
    result = 0
    summary["phase"] = "running"
    try:
        for case in summary["cases"]:
            print(f"Running {case['case_id']} ...", flush=True)
            report = run_case(args, summary, case, scanner)
            print(f"  {case['status']}: {case.get('metrics', {}).get('violations', '?')} mismatches", flush=True)
            save_summary(output, summary)
            if case.get("stop_batch"):
                summary.update(phase="aborted", stop_suite=True)
                result = 2
                break
            if case["case_id"] == "baseline" and case["status"] != "clean":
                summary["phase"] = "baseline_failed"
                result = 1 if case["status"] == "baseline_mismatch" else 2
                break
            if case["rule"] and args.mode == "smoke":
                expected = mismatch_keys(summary["smoke_expected_mismatches"])
                observed = mismatch_keys([record.to_dict() for record in report.records]) if report else set()
                passed = case["status"] == "detected" and expected == observed
                summary["smoke_check"] = "passed" if passed else "failed"
                if not passed:
                    result = 1 if case["status"] in ("detected", "no_mismatch_observed") else 2
            elif case["status"] in ("scan_error", "verification_error", "inconclusive"):
                result = 2
        else:
            summary["phase"] = "completed"
    except KeyboardInterrupt:
        summary["phase"] = "interrupted"
        result = 130
    finally:
        for case in summary["cases"]:
            if case["status"] == "pending":
                case["status"] = "not_run"
        summary.update(finished_at=timestamp(), exit_code=result)
        save_summary(output, summary)
    if args.mode == "smoke" and result == 0:
        print("PASS: clean baseline and the expected injected policy mismatch(es) verified")
    elif result == 0:
        print("Batch completed; inspect detected and no_mismatch_observed cases in the summary")
    else:
        print(f"Run needs attention (exit {result}); inspect the summary and per-case logs")
    print(f"Summary: {output / 'summary.json'}")
    print(f"CSV: {output / 'summary.csv'}")
    return result


STANDARD_CONFIGS = ("small network", "medium network", "large network", "super large network")


def run_standard_suite(args, scan_function=None):
    output = args.output.resolve()
    configurations = STANDARD_CONFIGS[:3] if args.config_dir == Path("standard") else STANDARD_CONFIGS
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("Use a new or empty output directory; existing results are preserved")
    for name in configurations:
        source = (ROOT / "config" / name).resolve()
        if output == source or source in output.parents or output in source.parents:
            raise ValueError("Output and input configuration directories must not overlap")
    output.mkdir(parents=True, exist_ok=True)
    suite = {"format_version": 2, "kind": "standard_config_suite", "mode": args.mode,
             "dry_run": args.dry_run, "phase": "running", "configurations": [],
             "selection": str(args.config_dir),
             "started_at": timestamp()}
    result = 0
    try:
        for name in configurations:
            child = copy.copy(args)
            child.config_dir = ROOT / "config" / name
            child.output = output / name.replace(" ", "-")
            print(f"Configuration: {name}", flush=True)
            entry = {"configuration": name, "output_directory": str(child.output)}
            try:
                code = run_suite(child, scan_function)
                data = json.loads((child.output / "summary.json").read_text())
                entry.update(exit_code=code, phase=data["phase"], counts=data["counts"],
                             planned_tcp_checks_per_case=data["planned_tcp_checks_per_case"],
                             smoke_check=data.get("smoke_check"))
                if data.get("stop_suite"):
                    entry["stop_suite"] = True
            except (ValueError, KeyError, OSError) as exc:
                code = 2
                entry.update(exit_code=code, phase="preparation_failed", error=str(exc))
                print(f"  {name}: {exc}", file=sys.stderr, flush=True)
            suite["configurations"].append(entry)
            write_json(output / "summary.json", suite)
            if code == 130:
                result = 130
                break
            result = max(result, code)
            if entry.get("stop_suite"):
                suite["phase"] = "aborted"
                break
        else:
            suite["phase"] = "prepared" if args.dry_run else "completed"
    except KeyboardInterrupt:
        result = 130
    finally:
        if result == 130:
            suite["phase"] = "interrupted"
        suite.update(exit_code=result, finished_at=timestamp())
        write_json(output / "summary.json", suite)
        fields = ["configuration", "phase", "exit_code", "smoke_check", "planned_tcp_checks_per_case", "error"]
        with (output / "summary.csv").open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(suite["configurations"])
    print(f"{'Three' if len(configurations) == 3 else 'Four'}-config suite summary: {output / 'summary.json'}")
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        with graceful_signals():
            return run_suite(args)
    except KeyboardInterrupt:
        print("batch v2: interrupted", file=sys.stderr)
        return 130
    except (ValueError, KeyError, OSError) as exc:
        print(f"batch v2: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
