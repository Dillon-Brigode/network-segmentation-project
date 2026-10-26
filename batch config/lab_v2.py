"""Owned Mininet lifecycle with a separate access-port worker for every VLAN."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import lab as v1
from runtime_v2 import BuildGuard, DEFAULT_MAX_LIVE_HOSTS, DEFAULT_MIN_FREE_MIB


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
            guard.check("building_nodes", index)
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
            guard.check("building_links", index)
            net.addLink(nodes[link["node1"]], nodes[link["node2"]], **v1._link_kwargs(link))
        for index, source in enumerate(plan["sources"]):
            guard.check("building_observers", index)
            worker = workers[source["name"]] = net.addHost(source["name"], ip=None)
            net.addLink(worker, nodes[source["switch"]], intfName1=source["interface"],
                        intfName2=source["switch_interface"])
        guard.check("starting_network")
        net.start()
        for index, link in enumerate(links["links"]):
            guard.check("configuring_ports", index)
            deps.configure_link_ports(nodes, {"links": [link]})
        for index, command in enumerate(commands):
            guard.check("installing_policy", index)
            v1._checked(nodes[router], *command)
        for source in plan["sources"]:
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
        yield {"workers": workers, "service_health": health}
    finally:
        errors = []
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
        # Retain owned process handles: Mininet terminate signals shells but does not join them.
        owned_nodes = list(getattr(net, "hosts", [])) + list(getattr(net, "switches", []))
        shells = [node.shell for node in owned_nodes if getattr(node, "shell", None) is not None]
        try:
            net.stop()
        except Exception as exc:
            errors.append(str(exc))
        for shell in shells:
            try:
                if shell.poll() is None:
                    v1._stop_process(shell)
                else:
                    shell.wait()
            except (OSError, subprocess.SubprocessError) as exc:
                errors.append(str(exc))
        try:
            guard.record("cleanup_failed" if errors else "stopped", errors=errors)
        except OSError as exc:
            errors.append(str(exc))
        if errors:
            message = "Lab cleanup errors: " + "; ".join(errors)
            if sys.exc_info()[0] is None:
                raise v1.LabError(message)
            print(message, file=sys.stderr)
