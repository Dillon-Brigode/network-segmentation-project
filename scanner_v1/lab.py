"""Owned Mininet testbed with one observer trunk and isolated VLAN workers.

Mininet is imported only when starting a lab. Importing this module, planning a
scan, and running unit tests do not require root or change host networking.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from ipaddress import IPv4Address, IPv4Interface
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import socket
import subprocess
import sys
import time
from types import SimpleNamespace


OBSERVER = "observer"
OBSERVER_INTERFACE = "observer-eth0"
BUILDER_DIR = Path(__file__).resolve().parents[1] / "examples" / "mutation-setup-test"


class LabError(RuntimeError):
    """A lab could not be prepared or its services were not healthy."""


def _load_dependencies():
    inserted = str(BUILDER_DIR) not in sys.path
    if inserted:
        sys.path.insert(0, str(BUILDER_DIR))
    try:
        from mininet.net import Mininet
        from mininet.node import OVSSwitch
        from build_network import LinuxRouter, configure_link_ports
        from network_policy import compile_policy
    except ImportError as exc:
        raise LabError("Mininet and the repository network builder must be importable; "
                       "use the system Python with Mininet installed.") from exc
    finally:
        if inserted:
            sys.path.remove(str(BUILDER_DIR))
    return SimpleNamespace(Mininet=Mininet, OVSSwitch=OVSSwitch,
                           LinuxRouter=LinuxRouter,
                           configure_link_ports=configure_link_ports,
                           compile_policy=compile_policy)


def _checked(node, *args):
    stdout, stderr, code = node.pexec(list(args))
    if code:
        raise LabError(f"{node.name}: {' '.join(map(str, args))}: {stderr or stdout}")


def _preflight(network, links, switch_interface):
    if os.geteuid() != 0:
        raise LabError("Starting Mininet requires root; use sudo with the lab command.")
    missing = [name for name in ("ip", "ovs-vsctl", "iptables", "mnexec")
               if shutil.which(name) is None]
    if missing:
        raise LabError("Missing lab tools: " + ", ".join(missing))
    try:
        ovs = subprocess.run(["ovs-vsctl", "--timeout=3", "list-br"],
                             capture_output=True, text=True, timeout=5, check=True)
        interfaces = subprocess.run(["ip", "-j", "link", "show"],
                                    capture_output=True, text=True, timeout=5, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise LabError("Cannot query Open vSwitch/Linux interfaces; ensure OVS is running.") from exc
    existing_bridges = set(ovs.stdout.splitlines())
    switch_names = {n["name"] for n in network["nodes"] if n["type"] == "switch"}
    existing_interfaces = {item["ifname"] for item in json.loads(interfaces.stdout)}
    planned_interfaces = {OBSERVER_INTERFACE, switch_interface}
    for link in links["links"]:
        for end in ("node1", "node2"):
            if f"{end}_interface" in link:
                planned_interfaces.add(link[f"{end}_interface"])
    collisions = (existing_bridges & switch_names) | (existing_interfaces & planned_interfaces)
    if collisions:
        raise LabError("Lab names already exist; stop the owning lab before running: "
                       + ", ".join(sorted(collisions)))


def _link_kwargs(link):
    kwargs = {}
    for number in (1, 2):
        end = f"node{number}"
        for suffix, key in (("port", f"port{number}"),
                            ("interface", f"intfName{number}")):
            if f"{end}_{suffix}" in link:
                kwargs[key] = link[f"{end}_{suffix}"]
        if f"{end}_ip" in link:
            kwargs[f"params{number}"] = {"ip": link[f"{end}_ip"]}
    return kwargs


def _configure_worker(observer, worker, source):
    """Create on the trunk, then move into a routing-isolated namespace."""
    interface = source["interface"]
    _checked(observer, "ip", "link", "add", "link", OBSERVER_INTERFACE,
             "name", interface, "type", "vlan", "id", str(source["vlan"]))
    _checked(observer, "ip", "link", "set", "dev", interface, "netns", str(worker.pid))
    _checked(worker, "sysctl", "-w", "net.ipv4.ip_forward=0")
    _checked(worker, "ip", "link", "set", "dev", "lo", "up")
    _checked(worker, "ip", "address", "add", source["address"], "dev", interface)
    _checked(worker, "ip", "link", "set", "dev", interface, "up")
    _checked(worker, "ip", "route", "add", "default", "via", source["gateway"],
             "dev", interface)


def _validate_plan(network, plan):
    nodes = {n["name"]: n for n in network["nodes"]}
    switch = plan["observer_switch"]
    if switch not in nodes or nodes[switch]["type"] != "switch":
        raise LabError(f"Observer switch is absent from the runtime network: {switch}")
    names = [OBSERVER] + [source["name"] for source in plan["sources"]]
    if len(names) != len(set(names)) or set(names) & nodes.keys():
        raise LabError("Observer/worker names must be unique and absent from the testbed.")
    if not plan["sources"]:
        raise LabError("At least one VLAN source is required.")
    seen_vlans = set()
    for source in plan["sources"]:
        vlan = source["vlan"]
        if type(vlan) is not int or not 1 <= vlan <= 4094 or vlan in seen_vlans:
            raise LabError("Worker VLAN IDs must be unique integers from 1 to 4094.")
        seen_vlans.add(vlan)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,15}", source["interface"]):
            raise LabError("Invalid worker interface name.")
        address = IPv4Interface(source["address"])
        if IPv4Address(source["gateway"]) not in address.network:
            raise LabError("A worker gateway must be inside its source subnet.")
    switch_interface = f"{switch}-scan"
    if len(switch_interface) > 15:
        raise LabError("Observer switch interface name exceeds Linux's 15-character limit.")
    return switch_interface


def _service_specs(network, targets):
    """Only instantiate explicitly declared TCP services on configured hosts.

    Configured shell commands are deliberately not executed: these listeners
    establish TCP readiness, not HTTP/printer/other application correctness.
    """
    hosts = {n["name"]: n for n in network["nodes"] if n["type"] == "host"}
    specs = []
    for target in targets:
        host = hosts.get(target["name"])
        if host is None:
            raise LabError(f"Target host is absent from runtime network: {target['name']}")
        actual_ip = str(IPv4Interface(host["ip"]).ip)
        if actual_ip != target["ip"]:
            raise LabError(f"Target {target['name']} has changed address ({actual_ip}); "
                           "this draft requires stable target IPs for service startup.")
        requested = set(target["tcp_ports"])
        ports = sorted({service["port"] for service in host.get("services", [])
                        if service.get("protocol") == "tcp" and service["port"] in requested})
        if any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
            raise LabError(f"Invalid configured TCP service port on {target['name']}")
        if ports:
            specs.append({"host": target["name"], "ip": actual_ip, "ports": ports,
                          "kind": "tcp_accept_standin"})
    return specs


def _stop_process(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)


def _start_services(nodes, specs, output_dir, processes, logs):
    health = []
    for index, spec in enumerate(specs):
        log_path = output_dir / f"service-{index}.log"
        log = log_path.open("w", encoding="utf-8")
        logs.append(log)
        spec["log"] = str(log_path)
        argv = [sys.executable, str(Path(__file__).resolve()), "serve", "--ip", spec["ip"],
                "--ports", ",".join(map(str, spec["ports"]))]
        server = nodes[spec["host"]].popen(argv, stdout=log, stderr=subprocess.STDOUT)
        processes.append(server)
        readiness_argv = argv.copy()
        readiness_argv[2] = "ready"
        checker = nodes[spec["host"]].popen(readiness_argv, stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE, text=True)
        processes.append(checker)
        try:
            stdout, stderr = checker.communicate(timeout=5)
        except subprocess.TimeoutExpired as exc:
            raise LabError(f"Service readiness timed out on {spec['host']}") from exc
        if checker.returncode != 0 or server.poll() is not None:
            raise LabError(f"Service startup failed on {spec['host']}; see {log_path}: {stderr}")
        results = json.loads(stdout)
        health.extend({"host": spec["host"], "scope": "destination_local", **result}
                      for result in results)
    return health


@contextmanager
def lab_session(config_dir: Path, plan: dict, output_dir: Path):
    """Yield namespace workers and service health; always tear down owned objects.

    config_dir may contain a mutation; plan remains the baseline scan scope.
    Worker subprocesses must be joined/stopped by the caller before exiting.
    Linux deletes moved VLAN subinterfaces when their worker namespaces end;
    stopping the observer's sole link also removes the VLAN parent device.
    """
    config_dir, output_dir = Path(config_dir), Path(output_dir)
    network = json.loads((config_dir / "network.json").read_text())
    links = json.loads((config_dir / "links.json").read_text())
    policy_path = config_dir / "policies.json"
    policy = json.loads(policy_path.read_text()) if policy_path.exists() else {}
    switch_interface = _validate_plan(network, plan)
    specs = _service_specs(network, plan["targets"])
    _preflight(network, links, switch_interface)
    deps = _load_dependencies()
    router, policy_commands = deps.compile_policy(network, links, policy)
    output_dir.mkdir(parents=True, exist_ok=True)
    net = deps.Mininet(controller=None, switch=deps.OVSSwitch)
    nodes, workers, processes, logs = {}, {}, [], []
    try:
        for node in network["nodes"]:
            name = node["name"]
            if node["type"] == "host":
                nodes[name] = net.addHost(name, ip=node.get("ip"),
                                          defaultRoute=node.get("default_route"))
            elif node["type"] == "router":
                nodes[name] = net.addHost(name, cls=deps.LinuxRouter, ip=None)
            elif node["type"] == "switch":
                nodes[name] = net.addSwitch(name, failMode="standalone")
            else:
                raise LabError(f"Unknown node type: {node['type']}")
        for link in links["links"]:
            net.addLink(nodes[link["node1"]], nodes[link["node2"]], **_link_kwargs(link))
        observer = net.addHost(OBSERVER, ip=None)
        net.addLink(observer, nodes[plan["observer_switch"]],
                    intfName1=OBSERVER_INTERFACE, intfName2=switch_interface)
        for source in plan["sources"]:
            workers[source["name"]] = net.addHost(source["name"], ip=None)
        net.start()
        deps.configure_link_ports(nodes, links)
        for command in policy_commands:
            _checked(nodes[router], *command)
        vlans = ",".join(str(source["vlan"]) for source in plan["sources"])
        _checked(nodes[plan["observer_switch"]], "ovs-vsctl", "set", "Port",
                 switch_interface, "vlan_mode=trunk", "tag=[]", f"trunks={vlans}")
        _checked(observer, "sysctl", "-w", "net.ipv4.ip_forward=0")
        _checked(observer, "ip", "link", "set", "dev", OBSERVER_INTERFACE, "up")
        for source in plan["sources"]:
            _configure_worker(observer, workers[source["name"]], source)
        health = _start_services(nodes, specs, output_dir, processes, logs)
        (output_dir / "service_health.json").write_text(json.dumps(health, indent=2) + "\n")
        yield {"workers": workers, "services": specs, "service_health": health}
    finally:
        # Every cleanup step gets a chance even if a previous step fails.
        cleanup_errors = []
        for process in reversed(processes):
            try:
                _stop_process(process)
            except (OSError, subprocess.SubprocessError) as exc:
                cleanup_errors.append(str(exc))
        for log in logs:
            log.close()
        try:
            net.stop()
        except Exception as exc:
            cleanup_errors.append(str(exc))
        if cleanup_errors:
            message = "Lab cleanup errors: " + "; ".join(cleanup_errors)
            if sys.exc_info()[0] is None:
                raise LabError(message)
            print(message, file=sys.stderr)


def _serve(ip, ports):
    with selectors.DefaultSelector() as selector:
        sockets = []
        try:
            for port in ports:
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sockets.append(listener)
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind((ip, port))
                listener.listen(32)
                listener.setblocking(False)
                selector.register(listener, selectors.EVENT_READ)
            while True:
                for key, _events in selector.select():
                    connection, _peer = key.fileobj.accept()
                    connection.close()
        finally:
            for listener in sockets:
                listener.close()


def _ready(ip, ports):
    pending = set(ports)
    deadline = time.monotonic() + 3
    while pending and time.monotonic() < deadline:
        for port in list(pending):
            try:
                with socket.create_connection((ip, port), timeout=0.1):
                    pending.remove(port)
            except OSError:
                pass
        if pending:
            time.sleep(0.05)
    print(json.dumps([{"ip": ip, "port": port, "ready": port not in pending}
                      for port in ports]))
    return 1 if pending else 0


def _main():
    parser = argparse.ArgumentParser(description="Internal owned-lab TCP listener/readiness worker")
    parser.add_argument("action", choices=("serve", "ready"))
    parser.add_argument("--ip", required=True)
    parser.add_argument("--ports", required=True)
    args = parser.parse_args()
    ip = str(IPv4Address(args.ip))
    ports = sorted(set(map(int, args.ports.split(","))))
    if any(not 1 <= port <= 65535 for port in ports):
        parser.error("ports must be between 1 and 65535")
    if args.action == "serve":
        _serve(ip, ports)
        return 0
    return _ready(ip, ports)


if __name__ == "__main__":
    raise SystemExit(_main())
