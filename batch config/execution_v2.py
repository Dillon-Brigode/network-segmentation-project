"""Bounded VLAN probing with cancellation before the owned lab is torn down."""
from concurrent.futures import CancelledError, FIRST_COMPLETED, ThreadPoolExecutor, wait
import json
from pathlib import Path
import subprocess
import sys
import threading
import time

from runtime_v2 import worker_count

PROBES = Path(__file__).resolve().parents[1] / "scanner_1.0" / "probes.py"


def run_worker(host, job, cancel=None):
    """Run the unchanged v1 probe program; allow all active workers to be stopped."""
    cancel = cancel if cancel is not None else threading.Event()
    if cancel.is_set():
        raise CancelledError()
    process = host.popen([sys.executable, "-B", str(PROBES)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    attempts = sum(len(target["tcp_ports"]) for target in job["targets"])
    deadline = time.monotonic() + 15 + (attempts + 256) * (job["timeout"] + job["interval"])
    payload = json.dumps(job)
    try:
        while True:
            if cancel.is_set():
                raise CancelledError()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError(f"Worker {job['source']['name']} exceeded its deadline")
            try:
                stdout, stderr = process.communicate(payload, timeout=min(0.25, remaining))
                break
            except subprocess.TimeoutExpired:
                # communicate retains partially written input and captured output.
                payload = None
        if process.returncode:
            raise RuntimeError(f"Worker {job['source']['name']} failed: {stderr.strip() or stdout.strip()}")
        return json.loads(stdout)
    except BaseException:
        if process.poll() is None:
            process.terminate()
        try:
            process.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
        raise


def run_sources(sources, workers, collect_source, save_results, guard=None, stage="probing"):
    """Keep at most N namespaces active; serialize evidence writes in source order."""
    maximum = min(worker_count(workers), len(sources))
    if not maximum:
        return []
    cancel = threading.Event()
    pool = ThreadPoolExecutor(max_workers=maximum, thread_name_prefix="netfish-vlan")
    pending, results = {}, {}
    next_index = 0

    def submit_one():
        nonlocal next_index
        index = next_index
        next_index += 1
        pending[pool.submit(collect_source, sources[index], cancel)] = index

    try:
        for _ in range(maximum):
            submit_one()
        while pending:
            if guard is not None:
                guard.check(stage, len(results), len(sources), workers=maximum, active=len(pending))
            done, _ = wait(pending, timeout=0.25, return_when=FIRST_COMPLETED)
            for future in done:
                index = pending.pop(future)
                results[index] = future.result()
                ordered = [results[index] for index in sorted(results)]
                save_results(ordered)
                print(f"{stage.capitalize()}: {len(results)}/{len(sources)} VLAN workers completed", flush=True)
                if next_index < len(sources):
                    submit_one()
        if guard is not None:
            guard.check(stage, len(results), len(sources), workers=maximum, active=0)
        return [results[index] for index in range(len(sources))]
    finally:
        # No node or network teardown may run while probe processes still own it.
        cancel.set()
        for future in pending:
            future.cancel()
        pool.shutdown(wait=True, cancel_futures=True)
