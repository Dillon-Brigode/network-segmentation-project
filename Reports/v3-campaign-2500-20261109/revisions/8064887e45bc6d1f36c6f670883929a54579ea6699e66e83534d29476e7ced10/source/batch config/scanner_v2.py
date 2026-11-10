#!/usr/bin/env python3
"""Distributed async Mininet scanner preserving v1 validation and evidence."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scanner_1.0"))

from planning_v2 import make_plan
from probes import MAX_TARGETS, MAX_TCP_PROBES, validate_job
from reporting import build_report, segmentation_targets
from scanner import job_for, parser, write_json
from execution_v2 import run_sources, run_worker
from budget_v2 import ProbeBudget, add_probe_arguments, interference_warnings, probe_settings
from lab_v2 import lab_session
from runtime_v2 import (DEFAULT_MAX_LIVE_HOSTS, DEFAULT_MIN_FREE_MIB, DEFAULT_WORKERS,
                        graceful_signals, validate_host_budget, worker_count)
from permutation_engine import ConfigBundle


def jobs_for(plan, source, mode, targets, args):
    job = job_for(plan, source, mode, targets, args)
    job["retries"] = getattr(args, "retries", 0)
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


def collect(host, jobs, worker=None, cancel=None, budget=None):
    combined = None
    for job in jobs:
        result = worker(host, job) if worker is not None else run_worker(host, job, cancel=cancel, budget=budget)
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
    # Extend only the v2 CLI; the original scanner execution remains available.
    lab_parser = next(action for action in cli._actions if isinstance(action, argparse._SubParsersAction)).choices["lab"]
    lab_parser.add_argument("--max-live-hosts", type=int, default=DEFAULT_MAX_LIVE_HOSTS)
    lab_parser.add_argument("--min-free-mib", type=int, default=DEFAULT_MIN_FREE_MIB)
    lab_parser.add_argument("--workers", type=worker_count, default=DEFAULT_WORKERS,
                            help="concurrent VLAN workers (1..16; default 4)")
    add_probe_arguments(lab_parser)
    lab_parser.add_argument("--reference-metrics", type=Path,
                            help="metrics.json from the same scan at lower concurrency/rate")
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
        runtime = ConfigBundle.load(args.config_dir)
        validate_host_budget(runtime.network, args.max_live_hosts)
        for source in plan["sources"]:
            for mode in ("inventory", "segmentation"):
                jobs_for(plan, source, mode, plan["targets"], args)
        if args.output.exists() and (not args.output.is_dir() or any(args.output.iterdir())):
            raise ValueError("Use a new or empty scan output directory")
        args.output.mkdir(parents=True, exist_ok=True)
        write_json(args.output / "plan.json", plan)
        settings = probe_settings(args)
        write_json(args.output / "execution.json", settings)
        budget = ProbeBudget(args.max_concurrent_probes, args.max_new_connections_per_second)
        scope = {key: plan[key] for key in ("sources", "targets", "tcp_ports", "scope", "baseline_hash")}
        identity = {"configuration_hash": runtime.baseline_hash(),
                    "plan_hash": hashlib.sha256(json.dumps(scope, sort_keys=True).encode()).hexdigest(),
                    "timeout": args.timeout, "interval": args.interval, "retries": args.retries,
                    "workers": args.workers}
        reference = json.loads(args.reference_metrics.read_text()) if args.reference_metrics else None
        # Validate references before starting the lab or sending traffic.
        interference_warnings(dict(budget.snapshot(), **identity), reference)
        metrics = {}
        def save_metrics(snapshot):
            metrics.update(snapshot, **identity)
            processes = [snapshot["coordinator"], *snapshot["probe_workers"].values()]
            for field in ("rss_mib", "open_fds"):
                key = f"peak_sampled_scanner_{field}"
                metrics[key] = max(metrics.get(key, 0), sum(item[field] or 0 for item in processes))
            available = snapshot["system_memory"]["available_mib"]
            if available is not None:
                metrics["min_sampled_available_mib"] = min(metrics.get("min_sampled_available_mib", available), available)
            metrics["warnings"] = interference_warnings(metrics, reference)
            temporary = args.output / "metrics.json.tmp"
            write_json(temporary, metrics)
            temporary.replace(args.output / "metrics.json")
        inventory, segmentation = [], []
        try:
            with graceful_signals(), lab_session(args.config_dir, plan, args.output,
                    max_live_hosts=args.max_live_hosts, min_free_mib=args.min_free_mib) as session:
                write_json(args.output / "service_health.json", session["service_health"])
                def phase(mode, targets):
                    def collect_source(source, cancel):
                        jobs = jobs_for(plan, source, mode, targets, args)
                        return collect(session["workers"][source["name"]], jobs, cancel=cancel, budget=budget)
                    def save(results):
                        destination = args.output / f"{mode}.json"
                        temporary = destination.with_suffix(".json.tmp")
                        write_json(temporary, results)
                        temporary.replace(destination)
                    return run_sources(plan["sources"], args.workers, collect_source, save,
                                       guard=session.get("guard"), stage=mode,
                                       budget=budget, save_metrics=save_metrics)

                inventory = phase("inventory", plan["targets"])
                if args.mode != "inventory":
                    targets = segmentation_targets(plan, inventory)
                    segmentation = phase("segmentation", targets)
                # Retain original outcomes, but do not score failures from a pressured run.
                save_metrics(budget.snapshot())
                if metrics["warnings"]:
                    for results in (inventory, segmentation):
                        for result in results:
                            for row in result["observations"]:
                                if row["outcome"] != "connected":
                                    row["measurement_interference"] = True
                    if inventory:
                        inventory[0]["errors"].extend(metrics["warnings"])
                    write_json(args.output / "inventory.json", inventory)
                    write_json(args.output / "segmentation.json", segmentation)
        except BaseException as exc:
            write_json(args.output / "failure.json", {"error": str(exc), "type": type(exc).__name__,
                       "measurement_interference": bool(metrics.get("warnings")) or "Low available memory" in str(exc)})
            raise
        report = build_report(plan, inventory, segmentation)
        for row in report["records"]:
            if row.get("measurement_interference") and row["outcome"] != "connected":
                row["verdict"] = "inconclusive"
        report["summary"] = dict(Counter(row["verdict"] for row in report["records"]))
        write_json(args.output / "report.json", report)
        print(json.dumps(report["summary"], sort_keys=True))
        return 2 if report["errors"] else 0
    except (ValueError, OSError, RuntimeError, ImportError) as exc:
        print(f"scanner v2: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
