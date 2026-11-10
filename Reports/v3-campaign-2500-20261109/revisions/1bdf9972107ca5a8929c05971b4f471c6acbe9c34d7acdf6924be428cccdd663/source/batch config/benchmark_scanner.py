#!/usr/bin/env python3
"""Unprivileged scheduler benchmark; synthetic waits or real loopback refusals.

The synthetic workload replaces only TCP IO with a fixed wait. It measures
timeout overlap, not network or gateway capacity. No external packets are sent.
"""
import argparse
from contextlib import redirect_stdout
import io
import json
import math
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

from execution_v2 import run_sources, run_worker
from budget_v2 import ProbeBudget, add_probe_arguments


class LocalHost:
    def __init__(self, delay):
        self.delay = delay
        self.processes = []

    def popen(self, command, **kwargs):
        if self.delay and Path(command[-1]).name == "async_probes_v2.py":
            program = ("import asyncio,sys; sys.path.insert(0,sys.argv[1]); "
                       "import async_probes_v2 as probes; "
                       f"delay={self.delay!r}; original=probes.tcp_probe; "
                       "exec('async def delayed(*a):\\n await asyncio.sleep(delay)\\n return await original(*a)'); "
                       "probes.tcp_probe=delayed; asyncio.run(probes.main())")
            command = [sys.executable, "-B", "-c", program, str(Path(__file__).resolve().parent)]
        elif self.delay:
            program = ("import sys,time; "
                       "sys.path.insert(0,sys.argv[1]); import probes; "
                       f"delay={self.delay!r}; "
                       "original=probes.tcp_probe; "
                       "probes.tcp_probe=lambda *a: (time.sleep(delay), original(*a))[1]; "
                       "probes.main()")
            command = [sys.executable, "-B", "-c", program,
                       str(Path(__file__).resolve().parents[1] / "scanner_1.0")]
        process = subprocess.Popen(command, **kwargs)
        self.processes.append(process)
        return process


def resources(pids):
    rss, descriptors = 0, 0
    for pid in pids:
        try:
            fields = Path(f"/proc/{pid}/statm").read_text().split()
            rss += int(fields[1]) * os.sysconf("SC_PAGE_SIZE")
            descriptors += len(list(Path(f"/proc/{pid}/fd").iterdir()))
        except (OSError, IndexError):
            pass
    return rss / 1048576, descriptors


def benchmark(args):
    hosts = [LocalHost(args.delay) for _ in range(args.workers)]
    budget = ProbeBudget(args.max_concurrent_probes, args.max_new_connections_per_second) if args.engine == "async" else None
    peak_rss, peak_fds = 0, 0
    stop = threading.Event()
    def sample():
        nonlocal peak_rss, peak_fds
        while not stop.is_set():
            pids = [os.getpid()] + [p.pid for h in hosts for p in h.processes if p.poll() is None]
            rss, fds = resources(pids)
            peak_rss, peak_fds = max(peak_rss, rss), max(peak_fds, fds)
            stop.wait(.01)
    # Reserve a non-listening local port so every real connect gets a refusal.
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        port = reserved.getsockname()[1]
        def collect(index, cancel):
            source = {"name": f"scan{index}", "vlan": index + 1, "interface": "lo",
                      "address": "127.0.0.1/8", "gateway": None}
            targets = [{"ip": f"127.0.{i // 250}.{i % 250 + 1}", "vlan": index + 1,
                        "tcp_ports": [port]} for i in range(args.probes)]
            job = {"mode": "inventory", "source": source, "targets": targets,
                   "timeout": .2, "interval": args.interval, "arp": False, "retries": args.retries}
            return run_worker(hosts[index], job, cancel, budget)
        sampler = threading.Thread(target=sample, daemon=True)
        sampler.start()
        started = time.monotonic()
        try:
            with redirect_stdout(io.StringIO()):
                results = run_sources(list(range(args.workers)), args.workers, collect, lambda rows: None)
        finally:
            elapsed = time.monotonic() - started
            stop.set()
            sampler.join()
    count = sum(len(result["observations"]) for result in results)
    return {"engine": args.engine, "workload": "synthetic_wait_then_loopback_refusal" if args.delay else "loopback_refusal",
            "workers": args.workers, "probes": count, "delay_seconds": args.delay,
            "interval_seconds": args.interval, "elapsed_seconds": round(elapsed, 4),
            "probes_per_second": round(count / elapsed, 2),
            "peak_process_tree_rss_mib": round(peak_rss, 2), "peak_process_tree_fds": peak_fds,
            "budget": budget.snapshot() if budget else None}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--engine", choices=("legacy", "async"), default="legacy")
    add_probe_arguments(cli)
    cli.add_argument("--workers", type=int, default=4)
    cli.add_argument("--probes", type=int, default=100, help="probes per worker (1..256)")
    cli.add_argument("--delay", type=float, default=.02, help="synthetic wait before each connection")
    cli.add_argument("--interval", type=float, default=0)
    cli.add_argument("-o", "--output", type=Path)
    args = cli.parse_args()
    if (not 1 <= args.workers <= 16 or not 1 <= args.probes <= 256 or
            not math.isfinite(args.delay) or args.delay < 0 or not 0 <= args.interval <= 1):
        cli.error("use 1..16 workers, 1..256 probes, finite nonnegative delay, and interval 0..1")
    result = benchmark(args)
    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, sort_keys=True))
