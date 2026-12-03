"""Bounded persistent helpers and a single paced controller-wide probe budget."""
import asyncio
from collections import Counter
from pathlib import Path
import shlex
import sys
import time


class Budget:
    def __init__(self, maximum=32, rate=25, min_free_mib=128, shared=None):
        self.maximum, self.rate, self.min_free_mib = maximum, rate, min_free_mib
        self.active = self.peak = self.started = self.completed = self.cancelled = 0
        self.outcomes = Counter()
        self.resource_errors = 0
        self.next_start = 0
        self.admission = asyncio.Lock()
        self.shared = shared
        if shared is not None and shared.maximum < maximum:
            self.maximum = shared.maximum

    def guard(self):
        try:
            lines = Path("/proc/meminfo").read_text().splitlines()
        except FileNotFoundError:
            return
        available = next((int(line.split()[1]) / 1024 for line in lines if line.startswith("MemAvailable:")), None)
        if available is not None and available < self.min_free_mib:
            raise RuntimeError(f"Low available memory: {available:.0f} MiB; reserve {self.min_free_mib}")

    async def acquire(self, count=1):
        if count > self.maximum:
            raise RuntimeError("Insufficient global socket permits")
        owner = object()
        held = 0
        reserved = False
        async with self.admission:
            try:
                while self.active + count > self.maximum:
                    self.guard()
                    await asyncio.sleep(.01)
                # Reserve the whole persistent stream set before pacing admissions.
                self.active += count
                reserved = True
                self.peak = max(self.peak, self.active)
                for _ in range(count):
                    self.guard()
                    if self.shared is not None:
                        while not self.shared.try_acquire(owner):
                            self.guard()
                            await asyncio.sleep(self.shared.admission_delay())
                    else:
                        while time.monotonic() < self.next_start:
                            self.guard()
                            await asyncio.sleep(min(.05, self.next_start - time.monotonic()))
                        self.next_start = time.monotonic() + 1 / self.rate
                    held += 1
                    self.started += 1
                return owner, count
            except BaseException:
                if self.shared is not None:
                    self.shared.abandon(owner)
                if reserved:
                    self.active -= count
                self.cancelled += held
                raise

    def release(self, lease, outcome="completed"):
        row = outcome if isinstance(outcome, dict) else {"outcome": outcome}
        owner, count = lease
        self.outcomes[row["outcome"]] += count
        self.resource_errors += bool(row.get("resource_exhaustion"))
        if self.shared is not None:
            for _ in range(count):
                self.shared.complete(owner, row)
            self.shared.abandon(owner)
        self.active -= count
        self.completed += count

    def snapshot(self):
        return {"active_probes": self.active, "peak_active_probes": self.peak,
                "started_probes": self.started, "completed_probes": self.completed,
                "cancelled_probes": self.cancelled, "outcomes": dict(self.outcomes),
                "resource_errors": self.resource_errors, "max_concurrent_probes": self.maximum,
                "max_new_connections_per_second": self.shared.rate if self.shared is not None else self.rate}


def helper_command(endpoint):
    transport = endpoint["transport"]
    kind = transport["kind"]
    # sys.argv[0] is the executable zipapp when deployed as one file.
    if sys.argv[0].endswith(".pyz"):
        command = [sys.executable, "-u", "-B", str(Path(sys.argv[0]).resolve()), "agent"]
    else:
        command = [sys.executable, "-u", "-B", "-m", "netfish.scanner", "agent"]
    if kind == "netns":
        return ["ip", "netns", "exec", transport["name"], *command]
    if kind == "pid":
        return ["nsenter", "--target", str(transport["pid"]), "--net", "--", *command]
    if kind == "ssh":
        remote = shlex.join([transport.get("python", "python3"), "-u", "-B", transport["bundle"], "agent"])
        return ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=5",
                "-o", "ServerAliveCountMax=2", "-p", str(transport.get("port", 22)), "--", transport["host"], remote]
    return command


class Agent:
    def __init__(self, process, budget, name):
        self.process, self.budget, self.name = process, budget, name
        self.lock = asyncio.Lock()
        self.closed = False
        self.cleanup_error = None

    @classmethod
    async def start(cls, endpoint, budget, name, log):
        process = await asyncio.create_subprocess_exec(*helper_command(endpoint), stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=log, limit=1_000_000)
        return cls(process, budget, name)

    async def call(self, job):
        async with self.lock:
            if self.closed:
                raise RuntimeError(f"Endpoint {self.name} is closed")
            lease = None
            async def exchange():
                nonlocal lease
                import json
                self.process.stdin.write((json.dumps(job, allow_nan=False) + "\n").encode())
                await self.process.stdin.drain()
                while True:
                    line = await self.process.stdout.readline()
                    if not line:
                        raise RuntimeError(f"Endpoint {self.name} exited; inspect its log")
                    event = json.loads(line)
                    if event.get("event") == "request" and lease is None:
                        lease = await self.budget.acquire()
                        self.process.stdin.write(b'{"grant": true}\n')
                        await self.process.stdin.drain()
                    elif event.get("event") == "complete" and lease is not None:
                        self.budget.release(lease, event["row"])
                        lease = None
                    elif event.get("event") == "result" and lease is None:
                        if "error" in event:
                            raise RuntimeError(f"{self.name}: {event['error']}")
                        return event["result"]
                    else:
                        raise RuntimeError("Invalid scanner endpoint event")
            try:
                # Budget waits obey the same deadline and cannot hang a job indefinitely.
                deadline = max(job.get("timeout", 2), job.get("duration", 0)) * 4 + 30
                return await asyncio.wait_for(exchange(), deadline)
            except BaseException:
                # EOF lets the helper stop streams and remove only nonce-owned mappings.
                try:
                    await self.close(graceful=False)
                except Exception as exc:
                    self.cleanup_error = str(exc)
                    raise
                finally:
                    if lease is not None:
                        self.budget.release(lease, "probe_error")
                raise

    async def close(self, graceful=True):
        if self.closed:
            return
        cleanup_error = None
        if graceful and self.process.returncode is None:
            try:
                await self.call({"op": "shutdown", "timeout": 5})
            except Exception as exc:
                cleanup_error = exc
        self.closed = True
        if self.process.stdin and not self.process.stdin.is_closing():
            self.process.stdin.close()
        try:
            await asyncio.wait_for(self.process.wait(), 25)
        except asyncio.TimeoutError:
            self.process.terminate()
            try:
                await asyncio.wait_for(self.process.wait(), 3)
            except asyncio.TimeoutError:
                self.process.kill()
                await self.process.wait()
            self.cleanup_error = f"Endpoint {self.name} required forced termination; cleanup unconfirmed"
            raise RuntimeError(self.cleanup_error)
        if cleanup_error is not None or self.process.returncode != 0:
            self.cleanup_error = f"Endpoint {self.name} cleanup failed: {cleanup_error or self.process.returncode}"
            raise RuntimeError(self.cleanup_error)


class Session:
    def __init__(self, plan, output, shared_budget=None):
        self.plan, self.output = plan, Path(output)
        settings = plan["settings"]
        self.budget = Budget(settings["max_concurrent_probes"], settings["max_new_connections_per_second"],
                             settings["min_free_mib"], shared_budget)
        self.agents, self.logs = {}, []
        self.hellos = {}
        self.start_lock = asyncio.Lock()
        self.upnp_lock = asyncio.Lock()
        self.cleanup_errors = []

    async def agent(self, name):
        async with self.start_lock:
            if name not in self.agents:
                self.budget.guard()
                log = (self.output / f"endpoint-{name}.log").open("wb")
                self.logs.append(log)
                agent = await Agent.start(self.plan["endpoints"][name], self.budget, name, log)
                self.agents[name] = agent
                greeting = await agent.call({"op": "ping"})
                self.hellos[name] = greeting
                from .engine import implementation_hash
                if not greeting.get("ready") or greeting.get("version") != "3.0.0" or greeting.get("implementation_hash") != implementation_hash():
                    await agent.close()
                    raise RuntimeError("Remote scanner helper version/code hash mismatch; copy the same bundle to every endpoint")
            if self.agents[name].closed:
                raise RuntimeError(f"Endpoint {name} has stopped; repeat the scan in a fresh output directory")
            return self.agents[name]

    async def call(self, name, job):
        job = dict(job, source=self.plan["endpoints"][name]["ip"])
        return await (await self.agent(name)).call(job)

    async def close(self):
        agents = list(self.agents.values())
        results = await asyncio.gather(*(agent.close() for agent in agents), return_exceptions=True)
        self.cleanup_errors.extend(str(result) for result in results if isinstance(result, BaseException))
        self.cleanup_errors.extend(agent.cleanup_error for agent in agents
                                   if agent.cleanup_error and agent.cleanup_error not in self.cleanup_errors)
        for log in self.logs:
            log.close()
