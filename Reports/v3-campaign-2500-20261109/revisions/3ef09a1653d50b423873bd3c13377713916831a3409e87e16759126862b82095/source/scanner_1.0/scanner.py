#!/usr/bin/env python3
"""Draft Netfish observer CLI. Planning is unprivileged; lab execution uses Mininet."""
from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
import subprocess
import sys

from planning import make_plan
from reporting import build_report, segmentation_targets

HERE = Path(__file__).resolve().parent


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n")


def integers(value):
    try:
        result = [int(p) for p in value.split(",")]
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Use comma-separated integers") from exc
    if not result:
        raise argparse.ArgumentTypeError("An empty list is not allowed")
    return result


def job_for(plan, source, mode, targets, args):
    selected = [dict(t) for t in targets if (t["vlan"] == source["vlan"]) == (mode == "inventory")]
    if mode == "inventory":
        for target in selected:
            target["tcp_ports"] = sorted(set(plan["tcp_ports"]) | set(target["tcp_ports"]))
    job = {"mode": mode, "source": source, "targets": selected, "timeout": args.timeout,
           "interval": args.interval, "arp": mode == "inventory" and not args.no_arp,
           "tcp_ports": plan["tcp_ports"]}
    if mode == "inventory" and args.discover:
        job["discovery_cidr"] = str(ipaddress.IPv4Interface(source["address"]).network)
    return job


def run_worker(host, job):
    # Each source is a different Mininet network namespace, never the coordinator.
    process = host.popen([sys.executable, "-B", str(HERE / "probes.py")],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    attempts = sum(len(t["tcp_ports"]) for t in job["targets"])
    if job.get("discovery_cidr"):
        attempts += 256 * len(job["tcp_ports"])
    deadline = 15 + (attempts + 256) * (job["timeout"] + job["interval"])
    try:
        stdout, stderr = process.communicate(json.dumps(job), timeout=deadline)
    except BaseException:
        process.terminate()
        try:
            process.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
        raise
    if process.returncode:
        raise RuntimeError(f"Worker {job['source']['name']} failed: {stderr.strip() or stdout.strip()}")
    return json.loads(stdout)


def parser():
    root = argparse.ArgumentParser(description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)
    for command in ("plan", "lab"):
        sub = commands.add_parser(command, help="write an unprivileged plan" if command == "plan" else "build and scan a Mininet lab")
        sub.add_argument("config_dir", type=Path)
        sub.add_argument("--intent", type=Path, help="original baseline directory; required for meaningful mutation comparisons")
        sub.add_argument("--vlans", type=integers, help="subset, e.g. 10,20")
        sub.add_argument("--observer-switch")
        sub.add_argument("--ports", type=integers, help="inventory TCP ports; default: union of declared TCP service ports")
        sub.add_argument("-o", "--output", type=Path, required=True)
        if command == "lab":
            sub.add_argument("--mode", choices=("inventory", "segmentation", "both"), default="both")
            sub.add_argument("--discover", action="store_true", help="ARP-sweep each selected subnet (max 256 usable addresses)")
            sub.add_argument("--no-arp", action="store_true", help="TCP only; no MAC discovery")
            sub.add_argument("--timeout", type=float, default=0.75)
            sub.add_argument("--interval", type=float, default=0.05)
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        plan = make_plan(args.intent or args.config_dir, args.vlans, args.observer_switch, args.ports)
        if args.command == "plan":
            write_json(args.output, plan)
            print(f"Plan: {args.output} ({len(plan['sources'])} VLAN workers, {len(plan['targets'])} seed hosts)")
            return 0
        if not 0.05 <= args.timeout <= 10 or not 0 <= args.interval <= 1:
            raise ValueError("Use timeout 0.05..10 seconds and interval 0..1 seconds")
        if args.discover and args.no_arp:
            raise ValueError("--discover requires ARP; omit --no-arp")
        # Validate all initial jobs before touching network resources.
        from probes import validate_job
        for source in plan["sources"]:
            validate_job(job_for(plan, source, "inventory", plan["targets"], args))
            validate_job(job_for(plan, source, "segmentation", plan["targets"], args))
        if args.output.exists() and any(args.output.iterdir()):
            raise ValueError("Use a new or empty output directory to preserve earlier experiments")
        args.output.mkdir(parents=True, exist_ok=True)
        write_json(args.output / "plan.json", plan)
        inventory, segmentation = [], []
        from lab import lab_session
        try:
            with lab_session(args.config_dir, plan, args.output) as session:
                write_json(args.output / "service_health.json", session["service_health"])
                # Inventory also supplies a local service-health control for segmentation-only runs.
                for source in plan["sources"]:
                    print(f"Inventory: {source['name']}", flush=True)
                    job = job_for(plan, source, "inventory", plan["targets"], args)
                    inventory.append(run_worker(session["workers"][source["name"]], job))
                    write_json(args.output / "inventory.json", inventory)
                if args.mode != "inventory":
                    targets = segmentation_targets(plan, inventory)
                    for source in plan["sources"]:
                        print(f"Segmentation: {source['name']}", flush=True)
                        job = job_for(plan, source, "segmentation", targets, args)
                        validate_job(job)
                        segmentation.append(run_worker(session["workers"][source["name"]], job))
                        write_json(args.output / "segmentation.json", segmentation)
        except BaseException as exc:
            write_json(args.output / "failure.json", {"error": str(exc), "type": type(exc).__name__})
            raise
        report = build_report(plan, inventory, segmentation)
        write_json(args.output / "report.json", report)
        print(json.dumps(report["summary"], sort_keys=True))
        print(f"Report: {args.output / 'report.json'}")
        return 2 if report["errors"] else 0
    except (ValueError, OSError, RuntimeError, ImportError) as exc:
        print(f"scanner: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
