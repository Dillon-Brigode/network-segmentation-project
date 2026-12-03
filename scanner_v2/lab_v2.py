"""Owned Mininet lifecycle with a separate access-port worker for every VLAN."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

import lab as v1
from runtime_v2 import (BuildGuard, DEFAULT_MAX_LIVE_HOSTS, DEFAULT_MIN_FREE_MIB,
                        deferred_cleanup_signals)

PORT_BATCH_SIZE = 64


def configure_ports(deps, nodes, links, guard):
    """Batch independent OVS port updates; retain v1 router-interface handling."""
    ports, router_links = [], []
    for link in links["links"]:
        for end in ("node1", "node2"):
            config = link.get(f"{end}_switch_port")
            if config is None:
                continue
            node = nodes[link[end]]
            if not isinstance(node, deps.OVSSwitch):
                raise ValueError(f"{node.name}: switch_port requires a switch")
            mode = config["mode"]
            if mode == "access":
                settings = [f"tag={config['vlan']}", "trunks=[]"]
            elif mode == "trunk":
                if not config["allowed_vlans"]:
                    raise ValueError("Trunks require an explicit allowed VLAN list")
                settings = ["tag=[]", "trunks=" + ",".join(map(str, config["allowed_vlans"]))]
            else:
                raise ValueError(f"Unknown switch port mode: {mode}")
            ports.append((node, ["set", "Port", link[f"{end}_interface"],
                                 f"vlan_mode={mode}", *settings]))
        if any(link.get(f"{end}_vlan_interfaces") for end in ("node1", "node2")):
            router_links.append({key: value for key, value in link.items() if not key.endswith("_switch_port")})
    for index in range(0, len(ports), PORT_BATCH_SIZE):
        guard.check("configuring_ports", index, len(ports))
        batch = ports[index:index + PORT_BATCH_SIZE]
        command = ["ovs-vsctl", "--timeout=15"]
        for _, settings in batch:
            command.extend(["--", *settings])
        # All OVSSwitch nodes use the same OVS database; one transaction replaces
        # dozens of process launches and switch reconfiguration waits.
        v1._checked(batch[0][0], *command)
    for index, link in enumerate(router_links):
        guard.check("configuring_router_interfaces", index, len(router_links))
        deps.configure_link_ports(nodes, {"links": [link]})


def stop_shells(shells):
    """Signal every owned shell first; share deadlines across all shell joins."""
    errors, waiting = [], []
    for shell in shells:
        try:
            if shell.poll() is None:
                shell.terminate()
            waiting.append(shell)
        except OSError as exc:
            errors.append(str(exc))
    deadline = time.monotonic() + 2
    survivors = []
    for shell in waiting:
        try:
            shell.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            survivors.append(shell)
        except OSError as exc:
            errors.append(str(exc))
    for shell in survivors:
        try:
            shell.kill()
        except OSError as exc:
            errors.append(str(exc))
    deadline = time.monotonic() + 2
    for shell in survivors:
        try:
            shell.wait(timeout=max(0, deadline - time.monotonic()))
        except (OSError, subprocess.SubprocessError) as exc:
            errors.append(str(exc))
    return errors


def cleanup_lab(net, processes, logs, guard):
    errors = []
    with deferred_cleanup_signals():
        try:
            guard.record("stopping")
        except OSError as exc:
            errors.append(str(exc))
        for process in reversed(processes):
            try:
                v1._stop_process(process)
            except (OSError, subprocess.SubprocessError) as exc:
                errors.append(str(exc))
        for log in logs:
            try:
                log.close()
            except OSError as exc:
                errors.append(str(exc))
        owned_nodes = list(getattr(net, "hosts", [])) + list(getattr(net, "switches", []))
        shells = [node.shell for node in owned_nodes if getattr(node, "shell", None) is not None]
        # Some Mininet releases wait without a deadline inside Node.cleanup().
        # Retain process handles and perform bounded group joins ourselves instead.
        for node in owned_nodes:
            node.waitExited = False
        try:
            net.stop()
        except Exception as exc:
            errors.append(str(exc))
        try:
            guard.record("stopping_shells", completed=0, total=len(shells))
        except OSError as exc:
            errors.append(str(exc))
        errors.extend(stop_shells(shells))
        try:
            guard.record("cleanup_failed" if errors else "stopped", errors=errors)
        except OSError as exc:
            errors.append(str(exc))
        if errors:
            message = "Lab cleanup errors: " + "; ".join(errors)
            if sys.exc_info()[0] is None:
                raise v1.LabError(message)
            print(message, file=sys.stderr)


def preflight(network, links, plan):
    if os.geteuid() != 0:
        raise v1.LabError("Starting Mininet requires root")
    missing = [name for name in ("ip", "ovs-vsctl", "iptables", "mnexec") if not shutil.which(name)]
    if missing:
        raise v1.LabError("Missing lab tools: " + ", ".join(missing))
    try:
        bridges = subprocess.run(["ovs-vsctl", "--timeout=3", "list-br"], capture_output=True,
                                 text=True, timeout=5, check=True)
        interfaces = subprocess.run(["ip", "-j", "link", "show"], capture_output=True,
                                    text=True, timeout=5, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise v1.LabError("Cannot query OVS/interfaces; ensure Open vSwitch is running") from exc
    planned = {source[key] for source in plan["sources"] for key in ("interface", "switch_interface")}
    planned.update(link[f"{end}_interface"] for link in links["links"]
                   for end in ("node1", "node2") if f"{end}_interface" in link)
    collisions = (set(bridges.stdout.splitlines()) &
                  {node["name"] for node in network["nodes"] if node["type"] == "switch"})
    collisions |= planned & {interface["ifname"] for interface in json.loads(interfaces.stdout)}
    if collisions:
        raise v1.LabError("Lab names already exist; stop the owning lab: " + ", ".join(sorted(collisions)))


@contextmanager
def lab_session(config_dir, plan, output_dir, *, max_live_hosts=DEFAULT_MAX_LIVE_HOSTS,
                min_free_mib=DEFAULT_MIN_FREE_MIB):
    config_dir, output_dir = Path(config_dir), Path(output_dir)
    network = json.loads((config_dir / "network.json").read_text())
    links = json.loads((config_dir / "links.json").read_text())
    policy_path = config_dir / "policies.json"
    policy = json.loads(policy_path.read_text()) if policy_path.exists() else {}
    specs = v1._service_specs(network, plan["targets"])
    names = {node["name"] for node in network["nodes"]}
    switches = {node["name"] for node in network["nodes"] if node["type"] == "switch"}
    if any(source["name"] in names or source["switch"] not in switches for source in plan["sources"]):
        raise v1.LabError("Worker names collide or an observer switch is missing")
    guard = BuildGuard(network, plan, output_dir, max_live_hosts, min_free_mib)
    preflight(network, links, plan)
    deps = v1._load_dependencies()
    router, commands = deps.compile_policy(network, links, policy)
    net = deps.Mininet(controller=None, switch=deps.OVSSwitch)
    nodes, workers, processes, logs = {}, {}, [], []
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
            else:
                raise v1.LabError(f"Unsupported runtime node type: {node['type']}")
        for index, link in enumerate(links["links"]):
            guard.check("building_links", index, len(links["links"]))
            net.addLink(nodes[link["node1"]], nodes[link["node2"]], **v1._link_kwargs(link))
        for index, source in enumerate(plan["sources"]):
            guard.check("building_observers", index, len(plan["sources"]))
            worker = workers[source["name"]] = net.addHost(source["name"], ip=None)
            net.addLink(worker, nodes[source["switch"]], intfName1=source["interface"],
                        intfName2=source["switch_interface"])
        guard.check("starting_network")
        net.start()
        configure_ports(deps, nodes, links, guard)
        for index, command in enumerate(commands):
            guard.check("installing_policy", index, len(commands))
            v1._checked(nodes[router], *command)
        for index, source in enumerate(plan["sources"]):
            guard.check("configuring_observers", index, len(plan["sources"]))
            worker, interface = workers[source["name"]], source["interface"]
            v1._checked(nodes[source["switch"]], "ovs-vsctl", "set", "Port", source["switch_interface"],
                        "vlan_mode=access", f"tag={source['vlan']}", "trunks=[]")
            for command in (["sysctl", "-w", "net.ipv4.ip_forward=0"],
                            ["ip", "link", "set", "dev", "lo", "up"],
                            ["ip", "address", "add", source["address"], "dev", interface],
                            ["ip", "link", "set", "dev", interface, "up"],
                            ["ip", "route", "add", "default", "via", source["gateway"], "dev", interface]):
                v1._checked(worker, *command)
        guard.check("starting_services")
        health = v1._start_services(nodes, specs, output_dir, processes, logs)
        guard.check("probing")
        yield {"workers": workers, "service_health": health, "guard": guard}
    finally:
        cleanup_lab(net, processes, logs, guard)
