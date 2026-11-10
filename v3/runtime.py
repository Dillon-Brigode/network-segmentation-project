"""Owned topology, persistent fixture agents, commands, and process cleanup."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import time

from .catalog import WAN_CLIENT, WAN_ROUTER
from .compat import (BuildGuard, ProbeBudget, ROOT, _link_kwargs, _load_dependencies,
                     cleanup_lab, configure_ports, preflight)
from .fixtures import write_json

ENDPOINT = Path(__file__).with_name("endpoint.py")


class SetupError(RuntimeError):
    pass


def stop_process(process):
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


class Agent:
    def __init__(self, runtime, name):
        self.runtime, self.name = runtime, name
        self.process = runtime.start(name, [sys.executable, "-u", "-B", str(ENDPOINT), "agent"],
                                     f"agent-{name}", pipes=True)
        self.buffer = bytearray()
        self.owner = object()
        runtime.budget.register(self.process.pid)

    def call(self, job):
        process, budget = self.process, self.runtime.budget
        process.stdin.write((json.dumps(job) + "\n").encode())
        process.stdin.flush()
        deadline = time.monotonic() + job.get("duration", job.get("timeout", 3)) * 3 + 10
        waiting = False
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while time.monotonic() < deadline:
                    self.runtime.guard.check("fixture_checks")
                    if waiting and budget.try_acquire(self.owner):
                        process.stdin.write(b'{"grant": true}\n')
                        process.stdin.flush()
                        waiting = False
                    ready = selector.select(budget.admission_delay() if waiting else .1)
                    if not ready:
                        continue
                    data = os.read(process.stdout.fileno(), 65536)
                    if not data:
                        raise SetupError(f"Fixture agent on {self.name} exited; see its log")
                    self.buffer.extend(data)
                    if len(self.buffer) > 1_000_000:
                        raise SetupError("Fixture agent exceeded its response limit")
                    while b"\n" in self.buffer:
                        line, _, remaining = self.buffer.partition(b"\n")
                        self.buffer = bytearray(remaining)
                        event = json.loads(line)
                        if event["event"] == "request" and not waiting:
                            waiting = True
                        elif event["event"] == "complete":
                            budget.complete(self.owner, event["row"])
                        elif event["event"] == "result":
                            if "error" in event:
                                raise SetupError(f"{self.name}: {event['error']}")
                            return event["result"]
                        else:
                            raise SetupError("Invalid fixture agent event")
                raise SetupError(f"Fixture helper deadline exceeded on {self.name}")
        except BaseException:
            self.close()
            raise

    def close(self):
        try:
            if not self.process.stdin.closed:
                self.process.stdin.close()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                stop_process(self.process)
        finally:
            self.process.stdout.close()
            self.runtime.budget.abandon(self.owner)
            self.runtime.budget.unregister(self.process.pid)


class Runtime:
    def __init__(self, nodes, guard, output, processes, logs, maximum=500, rate=100,
                 firewall_backend="iptables"):
        if firewall_backend not in ("iptables", "iptables-legacy"):
            raise ValueError("Unsupported fixture firewall backend")
        self.firewall_backend = firewall_backend
        self.nodes, self.guard, self.output = nodes, guard, Path(output)
        self.processes, self.logs, self.agents = processes, logs, {}
        self.budget = ProbeBudget(maximum, rate)
        self.commands = []

    def start(self, name, command, label, pipes=False):
        self.guard.check("starting_fixture_services")
        log = (self.output / f"{label}.log").open("wb")
        self.logs.append(log)
        process = self.nodes[name].popen(list(map(str, command)), stdin=subprocess.PIPE if pipes else subprocess.DEVNULL,
                                       stdout=subprocess.PIPE if pipes else log, stderr=log)
        self.processes.append(process)
        return process

    def agent(self, name):
        if name not in self.agents:
            self.agents[name] = Agent(self, name)
            self.agents[name].call({"op": "ping"})
        return self.agents[name]

    def command(self, name, command, allow_failure=False):
        command = list(map(str, command))
        if command[0] == "iptables":
            command[0] = self.firewall_backend
        elif command[0] == "iptables-save" and self.firewall_backend == "iptables-legacy":
            command[0] = "iptables-legacy-save"
        self.guard.check("configuring_fixture")
        process = self.nodes[name].popen(command, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, text=True)
        deadline = time.monotonic() + 8
        try:
            while True:
                self.guard.check("configuring_fixture")
                try:
                    stdout, stderr = process.communicate(timeout=.1)
                    break
                except subprocess.TimeoutExpired:
                    if time.monotonic() >= deadline:
                        raise SetupError(f"Command timed out: {command}")
            self.commands.append({"node": name, "argv": list(map(str, command)), "code": process.returncode,
                                  "stdout": stdout, "stderr": stderr})
            if process.returncode and not allow_failure:
                raise SetupError(f"{name}: {command}: {stderr or stdout}")
            return stdout
        finally:
            if process.poll() is None:
                stop_process(process)
            process.stdout.close()
            process.stderr.close()

    def wait(self, seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.guard.check("fixture_settling")
            time.sleep(min(.1, max(0, deadline - time.monotonic())))

    def ready_file(self, process, path):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise SetupError(f"Fixture service exited before readiness: {path}")
            if Path(path).is_file():
                return
            self.wait(.05)
        raise SetupError(f"Fixture service readiness timed out: {path}")

    def serve(self, role, ports, identity):
        ready = self.output / f"ready-{identity}.json"
        process = self.start(role["name"], [sys.executable, "-u", "-B", ENDPOINT, "serve", "--ip", role["ip"],
                            "--ports", *map(str, ports), "--identity", identity, "--ready", ready], identity)
        self.ready_file(process, ready)
        return process

    def close_agents(self):
        errors = []
        for agent in self.agents.values():
            try:
                agent.close()
            except Exception as exc:
                errors.append(str(exc))
        write_json(self.output / "commands.json", self.commands)
        write_json(self.output / "resources.json", self.budget.snapshot())
        if errors:
            raise SetupError("Fixture agent cleanup failed: " + "; ".join(errors))


@contextmanager
def lab_session(bundle, output, min_free_mib=2048, maximum=500, rate=100, wan=False,
                firewall_backend="iptables"):
    """Build the complete base topology once per case; expose actual endpoints."""
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    network, links = bundle.network, bundle.links
    guard = BuildGuard(network, {"sources": []}, output, max_hosts=64, min_free_mib=min_free_mib)
    checked_links = links
    if wan:
        checked_links = {"links": [*links["links"], {"node1_interface": "v3-wan0", "node2_interface": "v3-wan1"}]}
    preflight(network, checked_links, {"sources": []})
    deps = _load_dependencies()
    policy_router, policy_commands = deps.compile_policy(network, links, bundle.policy)
    routers = [node["name"] for node in network["nodes"] if node["type"] == "router"]
    if len(routers) != 1:
        raise SetupError("The v3 lab requires exactly one topology router")
    router = routers[0]
    if policy_router is not None and policy_router != router:
        raise SetupError("Policy compiler router does not match the topology router")
    net = deps.Mininet(controller=None, switch=deps.OVSSwitch)
    nodes, processes, logs = {}, [], []
    runtime = Runtime(nodes, guard, output, processes, logs, maximum, rate, firewall_backend)
    try:
        for index, node in enumerate(network["nodes"]):
            guard.check("building_nodes", index, len(network["nodes"]))
            name = node["name"]
            if node["type"] == "host":
                nodes[name] = net.addHost(name, ip=node.get("ip"), defaultRoute=node.get("default_route"))
            elif node["type"] == "router":
                nodes[name] = net.addHost(name, cls=deps.LinuxRouter, ip=None)
            elif node["type"] == "switch":
                nodes[name] = net.addSwitch(name, failMode="standalone")
        for index, link in enumerate(links["links"]):
            guard.check("building_links", index, len(links["links"]))
            net.addLink(nodes[link["node1"]], nodes[link["node2"]], **_link_kwargs(link))
        if wan:
            if "v3wan" in nodes:
                raise SetupError("Base configuration uses the reserved v3wan name")
            nodes["v3wan"] = net.addHost("v3wan", ip=f"{WAN_CLIENT}/30")
            net.addLink(nodes[router], nodes["v3wan"], intfName1="v3-wan0", intfName2="v3-wan1")
        guard.check("starting_network")
        net.start()
        configure_ports(deps, nodes, links, guard)
        for command in policy_commands:
            runtime.command(router, command)
        if wan:
            runtime.command(router, ["ip", "address", "add", f"{WAN_ROUTER}/30", "dev", "v3-wan0"])
            runtime.command(router, ["ip", "link", "set", "v3-wan0", "up"])
            runtime.command("v3wan", ["ip", "link", "set", "v3-wan1", "up"])
        runtime.router, runtime.dependencies = router, deps
        yield runtime
    finally:
        try:
            runtime.close_agents()
        finally:
            cleanup_lab(net, processes, logs, guard)
