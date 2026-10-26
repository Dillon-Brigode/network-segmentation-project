#!/usr/bin/env python3
"""Distributed Mininet scanner reusing v1 probes and evidence format."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scanner_1.0"))

from planning_v2 import make_plan
from probes import MAX_TARGETS, MAX_TCP_PROBES, validate_job
from reporting import build_report, segmentation_targets
from scanner import job_for, parser, run_worker, write_json
from lab_v2 import lab_session
from runtime_v2 import DEFAULT_MAX_LIVE_HOSTS, DEFAULT_MIN_FREE_MIB, graceful_signals, validate_host_budget
from permutation_engine import ConfigBundle


def jobs_for(plan, source, mode, targets, args):
    job = job_for(plan, source, mode, targets, args)
    if job.get("discovery_cidr"):
        raise ValueError("V2 batch scanning uses fixed inventory; CIDR discovery is unsupported")
    chunks, current, attempts = [], [], 0
    for target in job["targets"]:
        count = len(target["tcp_ports"])
        if current and (len(current) >= MAX_TARGETS or attempts + count > MAX_TCP_PROBES):
            chunks.append(validate_job(dict(job, targets=current)))
            current, attempts = [], 0
        current.append(target)
        attempts += count
    if current or not chunks:
        chunks.append(validate_job(dict(job, targets=current)))
    return chunks


def collect(host, jobs, worker=None):
    worker = worker if worker is not None else run_worker
    combined = None
    for job in jobs:
        result = worker(host, job)
        if combined is None:
            combined = dict(result, observations=list(result["observations"]),
                            errors=list(result.get("errors", [])), neighbors=list(result.get("neighbors", [])))
        else:
            combined["observations"].extend(result["observations"])
            combined["errors"].extend(result.get("errors", []))
            combined["neighbors"].extend(result.get("neighbors", []))
            combined["finished_at"] = result.get("finished_at")
    combined["job_chunks"] = len(jobs)
    return combined


def main(argv=None):
    cli = parser()
    # Extend only the v2 CLI; the original parser and source files remain unchanged.
    lab_parser = next(action for action in cli._actions if isinstance(action, argparse._SubParsersAction)).choices["lab"]
    lab_parser.add_argument("--max-live-hosts", type=int, default=DEFAULT_MAX_LIVE_HOSTS)
    lab_parser.add_argument("--min-free-mib", type=int, default=DEFAULT_MIN_FREE_MIB)
    args = cli.parse_args(argv)
    try:
        plan = make_plan(args.intent or args.config_dir, args.vlans, args.observer_switch)
        if args.ports:
            if len(set(args.ports)) > 64 or any(not 1 <= port <= 65535 for port in args.ports):
                raise ValueError("Use at most 64 TCP ports from 1 through 65535")
            plan["tcp_ports"] = sorted(set(args.ports))
        if args.command == "plan":
            write_json(args.output, plan)
            return 0
        if not 0.05 <= args.timeout <= 10 or not 0 <= args.interval <= 1:
            raise ValueError("Invalid probe timeout or interval")
        if args.discover or not args.no_arp:
            raise ValueError("V2 currently requires --no-arp and fixed inventory")
        validate_host_budget(ConfigBundle.load(args.config_dir).network, args.max_live_hosts)
        for source in plan["sources"]:
            for mode in ("inventory", "segmentation"):
                jobs_for(plan, source, mode, plan["targets"], args)
        if args.output.exists() and (not args.output.is_dir() or any(args.output.iterdir())):
            raise ValueError("Use a new or empty scan output directory")
        args.output.mkdir(parents=True, exist_ok=True)
        write_json(args.output / "plan.json", plan)
        inventory, segmentation = [], []
        try:
            with graceful_signals(), lab_session(args.config_dir, plan, args.output,
                    max_live_hosts=args.max_live_hosts, min_free_mib=args.min_free_mib) as session:
                write_json(args.output / "service_health.json", session["service_health"])
                for source in plan["sources"]:
                    print(f"Inventory: {source['name']} on {source['switch']}", flush=True)
                    jobs = jobs_for(plan, source, "inventory", plan["targets"], args)
                    inventory.append(collect(session["workers"][source["name"]], jobs))
                    write_json(args.output / "inventory.json", inventory)
                if args.mode != "inventory":
                    targets = segmentation_targets(plan, inventory)
                    for source in plan["sources"]:
                        print(f"Segmentation: {source['name']}", flush=True)
                        jobs = jobs_for(plan, source, "segmentation", targets, args)
                        segmentation.append(collect(session["workers"][source["name"]], jobs))
                        write_json(args.output / "segmentation.json", segmentation)
        except BaseException as exc:
            write_json(args.output / "failure.json", {"error": str(exc), "type": type(exc).__name__})
            raise
        report = build_report(plan, inventory, segmentation)
        write_json(args.output / "report.json", report)
        print(json.dumps(report["summary"], sort_keys=True))
        return 2 if report["errors"] else 0
    except (ValueError, OSError, RuntimeError, ImportError) as exc:
        print(f"scanner v2: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
