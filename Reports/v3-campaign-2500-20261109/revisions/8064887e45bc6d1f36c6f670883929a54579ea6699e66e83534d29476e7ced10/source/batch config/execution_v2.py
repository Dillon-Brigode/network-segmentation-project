"""Bounded VLAN probing with cancellation before the owned lab is torn down."""
from concurrent.futures import CancelledError, FIRST_COMPLETED, ThreadPoolExecutor, wait
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import threading
import time

from runtime_v2 import MAX_WORKERS, worker_count

PROBES = Path(__file__).resolve().parents[1] / "scanner_1.0" / "probes.py"
ASYNC_PROBES = Path(__file__).with_name("async_probes_v2.py")


def run_worker(host, job, cancel=None, budget=None):
    """Run in an existing namespace. The v2 scanner supplies its shared budget."""
    if budget is not None:
        return run_async_worker(host, job, cancel, budget)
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


def run_async_worker(host, job, cancel, budget):
    """Drain events while waiting for permits, so full budgets cannot deadlock.

    One existing VLAN thread handles one namespace process, independent of the
    number of probes. Pipes also work across network namespace boundaries.
    """
    cancel = cancel if cancel is not None else threading.Event()
    if cancel.is_set():
        raise CancelledError()
    owner = object()
    process = host.popen([sys.executable, "-B", str(ASYNC_PROBES)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    budget.register(process.pid)
    job = dict(job, max_concurrent_probes=budget.maximum, retries=job.get("retries", 0))
    attempts = sum(len(target["tcp_ports"]) for target in job["targets"])
    # Conservative even when all 16 workers share a single permit / slow rate.
    deadline = time.monotonic() + 15 + MAX_WORKERS * (attempts + 1) * (job.get("retries", 0) + 1) * (
        job["timeout"] + job["interval"] + 1 / budget.rate)
    waiting, result = False, None
    output, diagnostics = bytearray(), bytearray()
    try:
        process.stdin.write((json.dumps(job) + "\n").encode())
        process.stdin.flush()
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ, "stdout")
            selector.register(process.stderr, selectors.EVENT_READ, "stderr")
            while selector.get_map():
                if cancel.is_set():
                    raise CancelledError()
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"Worker {job['source']['name']} exceeded its deadline")
                if waiting and budget.try_acquire(owner):
                    process.stdin.write(b'{"grant": true}\n')
                    process.stdin.flush()
                    waiting = False
                for key, _ in selector.select(timeout=budget.admission_delay() if waiting else .05):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    if key.data == "stderr":
                        diagnostics.extend(chunk[:max(0, 65536 - len(diagnostics))])
                        continue
                    output.extend(chunk)
                    if len(output) > 8_000_000:
                        raise RuntimeError("Probe worker output exceeds its bounded job size")
                    while b"\n" in output:
                        line, _, remainder = output.partition(b"\n")
                        output = bytearray(remainder)
                        event = json.loads(line)
                        if event["event"] == "request" and not waiting:
                            waiting = True
                        elif event["event"] == "complete":
                            budget.complete(owner, event["row"])
                        elif event["event"] == "result" and result is None:
                            result = event["result"]
                        else:
                            raise RuntimeError("Invalid probe admission event")
        process.wait(timeout=3)
        if process.returncode or result is None or output:
            detail = diagnostics.decode(errors="replace").strip()
            raise RuntimeError(f"Worker {job['source']['name']} failed: {detail or 'incomplete result'}")
        return result
    finally:
        # Release leases only after the child is reaped and its sockets are gone.
        try:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        finally:
            for stream in (process.stdin, process.stdout, process.stderr):
                stream.close()
            budget.abandon(owner)
            budget.unregister(process.pid)


def run_sources(sources, workers, collect_source, save_results, guard=None, stage="probing",
                budget=None, save_metrics=None):
    """Keep at most N namespaces active; serialize evidence writes in source order."""
    maximum = min(worker_count(workers), len(sources))
    if not maximum:
        return []
    cancel = threading.Event()
    pool = ThreadPoolExecutor(max_workers=maximum, thread_name_prefix="netfish-vlan")
    pending, results = {}, {}
    next_index = 0
    last_sample = 0

    def sample(force=False):
        nonlocal last_sample
        now = time.monotonic()
        if budget is not None and save_metrics is not None and (force or now - last_sample >= 1):
            save_metrics(budget.snapshot())
            last_sample = now

    def submit_one():
        nonlocal next_index
        index = next_index
        next_index += 1
        pending[pool.submit(collect_source, sources[index], cancel)] = index

    try:
        for _ in range(maximum):
            submit_one()
        while pending:
            sample()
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
        sample(force=True)
