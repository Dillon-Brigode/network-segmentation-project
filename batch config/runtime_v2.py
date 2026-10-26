"""Live-build budgets, resource evidence, and graceful termination for v2."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import signal
import time

DEFAULT_MAX_LIVE_HOSTS = 256
DEFAULT_MIN_FREE_MIB = 2048


def memory_snapshot():
    values = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
            values[key] = int(value.split()[0]) // 1024
    return {"total_mib": values.get("MemTotal"), "available_mib": values.get("MemAvailable"),
            "swap_total_mib": values.get("SwapTotal"), "swap_free_mib": values.get("SwapFree")}


def validate_host_budget(network, maximum):
    count = sum(node["type"] == "host" for node in network["nodes"])
    if maximum < 1:
        raise ValueError("--max-live-hosts must be positive")
    if count > maximum:
        raise ValueError(f"Live build has {count} endpoint hosts; limit is {maximum}. "
                         f"Probe chunking/--vlans does not reduce the build. "
                         f"Use a smaller generated config or explicitly set --max-live-hosts {count} "
                         "after checking VM capacity")
    return count


class BuildGuard:
    def __init__(self, network, plan, output, max_hosts=DEFAULT_MAX_LIVE_HOSTS,
                 min_free_mib=DEFAULT_MIN_FREE_MIB):
        hosts = validate_host_budget(network, max_hosts)
        if min_free_mib < 1:
            raise ValueError("--min-free-mib must be positive")
        self.output = Path(output)
        self.min_free_mib = min_free_mib
        self.stage = None
        self.last_check = 0
        self.state = {"endpoint_hosts": hosts, "observers": len(plan["sources"]),
                      "switches": sum(node["type"] == "switch" for node in network["nodes"]),
                      "min_free_mib": min_free_mib, "max_live_hosts": max_hosts}
        self.check("preflight")

    def record(self, stage, **extra):
        memory = memory_snapshot()
        self.stage = stage
        self.state.update(stage=stage, memory=memory,
                          updated_at=datetime.now(timezone.utc).isoformat(), **extra)
        self.output.mkdir(parents=True, exist_ok=True)
        temporary = self.output / "lifecycle.json.tmp"
        temporary.write_text(json.dumps(self.state, indent=2) + "\n")
        temporary.replace(self.output / "lifecycle.json")
        return memory

    def check(self, stage, completed=0):
        now = time.monotonic()
        if stage == self.stage and completed % 25 and now - self.last_check < 2:
            return
        self.last_check = now
        memory = self.record(stage, completed=completed)
        available = memory["available_mib"]
        if available is None or available < self.min_free_mib:
            raise RuntimeError(f"Low available memory during {stage}: {available} MiB; "
                               f"reserve is {self.min_free_mib} MiB. Stopping the owned lab")


@contextmanager
def graceful_signals():
    """Convert terminal/termination signals into a single cleanup-unwinding interrupt."""
    watched = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    original = {number: signal.getsignal(number) for number in watched}
    def interrupt(number, frame):
        for watched_signal in watched:
            signal.signal(watched_signal, signal.SIG_IGN)
        raise KeyboardInterrupt(f"Received {signal.Signals(number).name}")
    try:
        for number in watched:
            signal.signal(number, interrupt)
        yield
    finally:
        for number, handler in original.items():
            signal.signal(number, handler)
