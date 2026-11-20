"""Measure fault activation to verified alert in live Mininet fixtures."""

import argparse
import asyncio
from collections import Counter
import csv
import json
import math
import os
from pathlib import Path
import statistics
import sys
import time
import traceback

from verifier.unifi_lab import classify_check, verify

from .campaign import locked, new_output
from .catalog import select_recipes
from .cli import bounded_seconds, doctor, positive, scanner_preflight
from .compat import ROOT, graceful_signals
from .fixtures import write_json
from .runtime import SetupError, lab_session
from .scanner.engine import run as scan
from .timing_fixtures import RULES, make_fixture, scanner_plan, set_fault
from .timing_matrix import MATRIX_RULES, CampaignCase, run_case, select_cases


def timing(activation, probe, published):
    before, after = activation["started_monotonic"], activation["confirmed_monotonic"]
    started, completed = probe["started_monotonic"], probe["completed_monotonic"]
    times = (before, after, started, completed, published)
    if not all(type(value) in (float, int) and math.isfinite(value) for value in times) or tuple(sorted(times)) != times:
        raise ValueError("The matching probe must start after activation and finish before the alert")
    return {"activation_started_monotonic": before, "activation_confirmed_monotonic": after,
            "probe_started_monotonic": started, "probe_completed_monotonic": completed,
            "alert_published_monotonic": published, "lower_seconds": published - after,
            "upper_seconds": published - before}


def scan_once(frozen, path, runtime):
    path.mkdir(parents=True)
    scanned = asyncio.run(scan(frozen, path / "scanner", shared_budget=runtime.budget))
    if scanned["status"] == "interrupted":
        raise KeyboardInterrupt
    verified = verify(frozen, path / "scanner")
    write_json(path / "verification.json", verified)
    return verified, time.monotonic()


def phase(runtime, frozen, folder, target, attempts, interval, expected_fault=None, activation=None):
    result = {"status": "inconclusive", "attempts": []}
    check = next(row for row in frozen["checks"] if row["id"] == target)
    for number in range(1, attempts + 1):
        path = folder / f"attempt-{number:02}"
        verified, published = scan_once(frozen, path, runtime)
        by_id = {row["id"]: row for row in verified["records"]}
        observed = by_id[target]
        verdict = observed["verdict"]
        controls = all(by_id[identifier]["status"] == "pass" for identifier in check["controls"])
        result["attempts"].append({"number": number, "status": verified["status"], "verdict": verdict,
                                   "positive_controls_passed": controls})
        if observed["status"] == "violation" and verdict != expected_fault:
            result["status"] = "unexpected_finding"
            return result
        if verified["status"] == "completed" and controls:
            if expected_fault is None and observed["status"] == "pass":
                result["status"] = "confirmed"
                return result
            if expected_fault is not None and verdict == expected_fault:
                probe = json.loads((path / "scanner" / "checks" / f"{target}.json").read_text())
                if verdict == "unexpected_reachability":
                    # A live connection must be to the designated fixture listener to time this case.
                    witness, _, _ = classify_check(frozen, {**check, "expect": True}, probe["evidence"], controls)
                    if witness != "expected_reachability":
                        result["status"] = "unexpected_finding"
                        return result
                result.update(status="detected", timing=timing(activation, probe, published), alert_attempt=number)
                return result
        if number < attempts:
            runtime.wait(interval)
    if expected_fault and all(row["status"] == "completed" and row["positive_controls_passed"]
                              for row in result["attempts"]):
        result["status"] = "missed"
    return result


def run_trial(fixture, folder, attempts, interval, record):
    folder.mkdir(parents=True)
    runtime_folder = folder / "runtime"
    with lab_session(fixture.baseline, runtime_folder, maximum=8, rate=25) as runtime:
        pids = {name: runtime.nodes[name].pid for name in (fixture.source, fixture.destination)}
        frozen = scanner_plan(fixture, pids)
        target = next(check for check in frozen["checks"] if check["controls"])
        runtime.serve({"name": fixture.destination, "ip": fixture.destination_ip}, [fixture.port], target["identity"])
        write_json(folder / "intent.json", frozen)
        runtime.wait(0.2)
        print("  Checking baseline", flush=True)
        record["baseline"] = phase(runtime, frozen, folder / "baseline", target["id"], attempts, interval)
        if record["baseline"]["status"] != "confirmed":
            record["status"] = "baseline_failed"
            return
        print("  Applying test mutation", flush=True)
        activation = {"started_monotonic": time.monotonic()}
        try:
            set_fault(runtime, fixture, True)
            activation["confirmed_monotonic"] = time.monotonic()
            write_json(folder / "activation.json", activation)
            record["fault"] = phase(runtime, frozen, folder / "fault", target["id"], attempts, interval,
                                    expected_fault=fixture.fault_verdict, activation=activation)
        finally:
            print("  Restoring baseline", flush=True)
            set_fault(runtime, fixture, False)
        record["restored"] = phase(runtime, frozen, folder / "restored", target["id"], attempts, interval)
        record["status"] = record["fault"]["status"] if record["restored"]["status"] == "confirmed" else "restoration_failed"


def describe(fixture):
    if isinstance(fixture, CampaignCase):
        return {"rule": fixture.rule, "config": fixture.config, "target": fixture.target,
                "baseline_hash": fixture.baseline.baseline_hash(), "mutant_hash": fixture.mutant.baseline_hash(),
                "mutation_id": fixture.mutation.id, "recipe": fixture.spec["recipe"]["id"]}
    return {"rule": fixture.rule, "source": fixture.source, "destination": fixture.destination,
            "port": fixture.port, "baseline_expected_reachable": fixture.expected_reachable,
            "expected_fault_verdict": fixture.fault_verdict,
            "baseline_hash": fixture.baseline.baseline_hash(), "mutant_hash": fixture.mutant.baseline_hash(),
            "mutation_id": fixture.mutation.id}


def write_summary(output, summary, rules):
    by_class = []
    for rule in rules:
        records = [row for row in summary["trials"] if row["rule"] == rule]
        measurements = [row["fault"]["timing"] for row in records if row["status"] == "detected"]
        row = {"rule": rule, "attempted": len(records), "measured": len(measurements)}
        if measurements:
            lower = [sample["lower_seconds"] for sample in measurements]
            upper = [sample["upper_seconds"] for sample in measurements]
            row.update(min_lower_seconds=min(lower), median_lower_seconds=statistics.median(lower),
                       median_upper_seconds=statistics.median(upper), max_upper_seconds=max(upper))
        by_class.append(row)
    summary["counts"] = dict(Counter(row["status"] for row in summary["trials"]))
    summary["latency_by_class"] = by_class
    write_json(output / "summary.json", summary)
    temporary = output / "latency_by_class.csv.tmp"
    with temporary.open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=("rule", "attempted", "measured", "min_lower_seconds",
                                                   "median_lower_seconds", "median_upper_seconds", "max_upper_seconds"))
        writer.writeheader()
        writer.writerows(by_class)
    temporary.replace(output / "latency_by_class.csv")


def announce_stop():
    print("Stop requested. Wait for Mininet cleanup to finish.", file=sys.stderr, flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "run"):
        mode = modes.add_parser(name, help="write fixtures without Mininet" if name == "plan" else "run the timed trials")
        mode.add_argument("--rule", action="append", choices=MATRIX_RULES, help="repeat to select multiple classes")
        mode.add_argument("--campaign", type=Path, help="frozen v3 campaign directory for all mutation classes")
        mode.add_argument("-o", "--output", type=Path, required=True)
    run = modes.choices["run"]
    run.add_argument("--repetitions", type=positive, default=5)
    run.add_argument("--attempts", type=positive, default=5, help="maximum scans in each phase")
    run.add_argument("--interval-seconds", type=bounded_seconds(0, 5), default=0.2, help="wait between scan attempts")
    args = parser.parse_args(argv)
    rules = list(dict.fromkeys(args.rule or (MATRIX_RULES if args.campaign else RULES)))
    output = args.output.resolve()
    try:
        new_output(output)
        output.mkdir(parents=True, exist_ok=True)
        (output / ".run").touch(exist_ok=False)
        fixtures = select_cases(args.campaign, rules) if args.campaign else [make_fixture(rule) for rule in rules]
        for fixture in fixtures:
            destination = output / "fixtures" / fixture.rule
            fixture.baseline.write(destination / "baseline")
            fixture.mutant.write(destination / "mutant")
            write_json(destination / "mutation.json", fixture.mutation.to_dict())
            if isinstance(fixture, CampaignCase):
                write_json(destination / "experiment.json", fixture.spec)
                write_json(destination / "scanner-intent.json", fixture.plan)
                write_json(destination / "label.json", fixture.label)
        manifest = {"format_version": 1, "fixtures": [describe(item) for item in fixtures],
                    "source_campaign": str(args.campaign.resolve()) if args.campaign else None,
                    "settings": {key: getattr(args, key, None) for key in ("repetitions", "attempts", "interval_seconds")}}
        write_json(output / "manifest.json", manifest)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Timing campaign: {exc}", file=sys.stderr)
        return 2
    summary = {"format_version": 1, "status": "planned", "trials": [], "errors": []}
    try:
        if args.command == "plan":
            return 0
        if os.geteuid() != 0:
            raise SetupError("Run the live campaign with sudo on the Mininet VM")
        protocol_recipes = [fixture.spec["recipe"]["id"] for fixture in fixtures
                            if isinstance(fixture, CampaignCase) and fixture.protocol]
        if protocol_recipes:
            preflight = scanner_preflight(doctor(select_recipes(protocol_recipes)))
            write_json(output / "preflight.json", preflight)
            if not preflight["ready"]:
                raise SetupError("Mininet or protocol prerequisites are missing. See preflight.json")
        summary["status"] = "running"
        with locked(ROOT / ".v3-vm.lock"), graceful_signals(on_interrupt=announce_stop):
            for fixture in fixtures:
                for repetition in range(1, args.repetitions + 1):
                    name = f"trials/{fixture.rule}/{repetition:02}"
                    record = {"rule": fixture.rule, "repetition": repetition, "directory": name, "status": "running"}
                    summary["trials"].append(record)
                    write_summary(output, summary, rules)
                    print(f"{fixture.rule} {repetition}/{args.repetitions} starting Mininet", flush=True)
                    try:
                        if isinstance(fixture, CampaignCase):
                            run_case(fixture, output / name, args.attempts, args.interval_seconds, record, timing)
                        else:
                            run_trial(fixture, output / name, args.attempts, args.interval_seconds, record)
                    except KeyboardInterrupt:
                        record["status"] = "interrupted"
                        raise
                    except Exception as exc:
                        record.update(status="error", error=f"{type(exc).__name__}: {exc}", traceback=traceback.format_exc())
                        print(f"{fixture.rule} {repetition}/{args.repetitions}: {record['error']}", file=sys.stderr, flush=True)
                    finally:
                        lifecycle = output / name / "runtime" / "lifecycle.json"
                        cleanup = json.loads(lifecycle.read_text()) if lifecycle.is_file() else {}
                        record["cleanup_confirmed"] = cleanup.get("stage") == "stopped" and not cleanup.get("errors")
                        if record["status"] == "detected" and not record["cleanup_confirmed"]:
                            record["status"] = "cleanup_unconfirmed"
                        write_json(output / name / "trial.json", record)
                        write_summary(output, summary, rules)
                    print(f"{fixture.rule} {repetition}/{args.repetitions}: {record['status']}", flush=True)
                    if not record["cleanup_confirmed"]:
                        raise SetupError(f"Mininet startup or cleanup is unconfirmed. See {output / name}")
        summary["status"] = "completed"
        return 0 if all(row["status"] == "detected" for row in summary["trials"]) else 2
    except KeyboardInterrupt:
        summary["status"] = "interrupted"
        if summary["trials"]:
            trial = summary["trials"][-1]
            if trial.get("cleanup_confirmed"):
                print("Mininet cleanup confirmed.", flush=True)
            else:
                print(f"Mininet cleanup unconfirmed. See {output / trial['directory'] / 'runtime/lifecycle.json'}",
                      file=sys.stderr, flush=True)
        return 130
    except Exception as exc:
        summary["status"] = "error"
        summary["errors"].append(str(exc))
        print(f"Timing campaign: {exc}", file=sys.stderr)
        return 2
    finally:
        write_summary(output, summary, rules)
        print(f"Timing campaign {summary['status']}: {output / 'summary.json'}")


if __name__ == "__main__":
    raise SystemExit(main())
