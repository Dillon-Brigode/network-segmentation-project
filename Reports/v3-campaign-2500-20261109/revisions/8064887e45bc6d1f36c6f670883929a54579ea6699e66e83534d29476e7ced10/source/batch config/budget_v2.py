"""One run-wide probe budget, paced admission, and inexpensive Linux metrics."""
import argparse
from collections import Counter, deque
import math
import os
from pathlib import Path
import threading
import time

DEFAULT_MAX_CONCURRENT_PROBES = 500
DEFAULT_MAX_NEW_CONNECTIONS_PER_SECOND = 100


def positive_integer(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("Use a positive integer")
    return number


def connection_rate(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("Use a finite positive connection rate")
    return number


def retry_count(value):
    number = int(value)
    if not 0 <= number <= 10:
        raise argparse.ArgumentTypeError("Use 0..10 retries")
    return number


def add_probe_arguments(parser):
    parser.add_argument("--max-concurrent-probes", type=positive_integer,
                        default=DEFAULT_MAX_CONCURRENT_PROBES,
                        help="global simultaneous TCP attempts across all VLANs (default 500)")
    parser.add_argument("--max-new-connections-per-second", type=connection_rate,
                        default=DEFAULT_MAX_NEW_CONNECTIONS_PER_SECOND,
                        help="global paced TCP admissions, including retries (default 100)")
    parser.add_argument("--retries", type=retry_count, default=0)


def probe_settings(args):
    return {"workers": args.workers, "timeout": args.timeout, "interval": args.interval,
            "max_concurrent_probes": args.max_concurrent_probes,
            "max_new_connections_per_second": args.max_new_connections_per_second,
            "retries": args.retries}


def process_snapshot(pid):
    """RSS and FD counts; absent /proc entries are normal for exiting workers."""
    try:
        rss = int(Path(f"/proc/{pid}/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")
        fds = len(list(Path(f"/proc/{pid}/fd").iterdir()))
        return {"rss_mib": round(rss / 1048576, 3), "open_fds": fds}
    except (OSError, IndexError, ValueError):
        return {"rss_mib": None, "open_fds": None}


def interference_warnings(current, reference=None):
    """Compare equivalent scans; denied traffic alone is not pressure evidence."""
    warnings = []
    if current["resource_errors"]:
        warnings.append("Potential measurement interference: local socket resources were exhausted; "
                        "failed observations are inconclusive. Reduce probe concurrency/rate and repeat.")
    if reference is not None:
        required = {"configuration_hash", "plan_hash", "timeout", "retries", "interval",
                    "max_concurrent_probes", "max_new_connections_per_second", "completed_probes",
                    "timeout_rate", "error_rate"}
        if not isinstance(reference, dict) or not required <= reference.keys():
            raise ValueError("Reference metrics are incomplete")
        for key in ("max_concurrent_probes", "max_new_connections_per_second", "completed_probes", "timeout_rate", "error_rate"):
            value = reference[key]
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise ValueError(f"Invalid reference metric: {key}")
        if any(current.get(key) != reference.get(key) for key in ("configuration_hash", "plan_hash", "timeout", "retries", "interval")):
            raise ValueError("Reference metrics must use the same configuration, scope, timeout, interval, and retries")
        increased = (current["max_concurrent_probes"] > reference["max_concurrent_probes"] or
                     current["max_new_connections_per_second"] > reference["max_new_connections_per_second"] or
                     current.get("workers", 0) > reference.get("workers", 0))
        if increased and min(current["completed_probes"], reference["completed_probes"]) >= 20:
            for field in ("timeout_rate", "error_rate"):
                before, after = reference[field], current[field]
                if after - before >= .1 and after >= 2 * before:
                    warnings.append(f"Potential measurement interference: {field} increased from {before:.1%} "
                                    f"to {after:.1%} with higher concurrency/rate. Check gateway pressure "
                                    "and repeat at the reference limits; failed observations are inconclusive.")
    return warnings


class ProbeBudget:
    """Shared by the existing VLAN threads; never block a thread holding a worker.

    Each worker can queue one admission. FIFO admission avoids namespace
    starvation. Tokens are issued just in time, without accumulating burst credit.
    Workers report completion only after closing their socket.
    """
    def __init__(self, maximum=DEFAULT_MAX_CONCURRENT_PROBES,
                 rate=DEFAULT_MAX_NEW_CONNECTIONS_PER_SECOND):
        if type(maximum) is not int or maximum < 1:
            raise ValueError("max_concurrent_probes must be a positive integer")
        if type(rate) not in (int, float) or not math.isfinite(rate) or rate <= 0:
            raise ValueError("max_new_connections_per_second must be finite and positive")
        self.maximum, self.rate = maximum, rate
        self.lock = threading.Lock()
        self.waiting = deque()
        self.owners = Counter()
        self.pids = set()
        self.active = self.peak = self.started = self.completed = self.cancelled = 0
        self.outcomes = Counter()
        self.resource_errors = 0
        self.next_start = 0
        self.since = time.monotonic()

    def try_acquire(self, owner):
        with self.lock:
            if owner not in self.waiting:
                self.waiting.append(owner)
            now = time.monotonic()
            if self.waiting[0] != owner or self.active >= self.maximum or now < self.next_start:
                return False
            self.waiting.popleft()
            if not self.started:
                self.since = now
            self.active += 1
            self.started += 1
            self.peak = max(self.peak, self.active)
            self.owners[owner] += 1
            self.next_start = now + 1 / self.rate
            return True

    def complete(self, owner, row):
        with self.lock:
            if not self.owners[owner]:
                raise RuntimeError("Worker completed a probe without a global permit")
            self.owners[owner] -= 1
            self.active -= 1
            self.completed += 1
            self.outcomes[row["outcome"]] += 1
            self.resource_errors += bool(row.get("resource_exhaustion"))

    def admission_delay(self):
        with self.lock:
            if self.active >= self.maximum:
                return .005
            return min(.05, max(.0005, self.next_start - time.monotonic()))

    def abandon(self, owner):
        with self.lock:
            held = self.owners.pop(owner, 0)
            self.active -= held
            self.cancelled += held
            if owner in self.waiting:
                self.waiting.remove(owner)

    def register(self, pid):
        with self.lock:
            self.pids.add(pid)

    def unregister(self, pid):
        with self.lock:
            self.pids.discard(pid)

    def snapshot(self):
        with self.lock:
            elapsed = max(time.monotonic() - self.since, .000001)
            result = {"active_probes": self.active, "peak_active_probes": self.peak,
                      "started_probes": self.started, "completed_probes": self.completed,
                      "cancelled_probes": self.cancelled, "outcomes": dict(self.outcomes),
                      "resource_errors": self.resource_errors,
                      "completion_rate_per_second": round(self.completed / elapsed, 3),
                      "timeout_rate": self.outcomes["timeout"] / max(1, self.completed),
                      "error_rate": self.outcomes["probe_error"] / max(1, self.completed),
                      "max_concurrent_probes": self.maximum,
                      "max_new_connections_per_second": self.rate}
            pids = list(self.pids)
        result["coordinator"] = process_snapshot(os.getpid())
        result["probe_workers"] = {str(pid): process_snapshot(pid) for pid in pids}
        from runtime_v2 import memory_snapshot
        result["system_memory"] = memory_snapshot()
        return result
