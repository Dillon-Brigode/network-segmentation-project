"""Full-topology observer planning; preserve v1's JSON evidence format."""
from ipaddress import IPv4Address, IPv4Interface
from pathlib import Path

from permutation_engine import ConfigBundle, SemanticModel, validate_bundle


def observer_switch(model, vlan, requested=None):
    adjacency = {switch: set() for switch in model.switches}
    for link in model.bundle.links["links"]:
        a, b = link["node1"], link["node2"]
        if a not in adjacency or b not in adjacency:
            continue
        if all(link.get(f"{end}_switch_port", {}).get("mode") == "trunk" and
               vlan in link[f"{end}_switch_port"].get("allowed_vlans", [])
               for end in ("node1", "node2")):
            adjacency[a].add(b)
            adjacency[b].add(a)
    access = {port.switch_name for port in model.access_ports if port.vlan == vlan}
    required = set(access)
    for ref in model.router_vlans:
        if ref.vlan != vlan:
            continue
        link = model.bundle.links["links"][ref.link_index]
        end = "node2" if ref.endpoint == "node1" else "node1"
        port = link.get(f"{end}_switch_port", {})
        if port.get("mode") != "trunk" or vlan not in port.get("allowed_vlans", []):
            raise ValueError(f"VLAN {vlan} has no valid baseline router trunk")
        required.add(link[end])
    candidates = [requested] if requested else sorted(access) + sorted(set(adjacency) - access)
    for candidate in candidates:
        if candidate not in adjacency:
            continue
        reached, pending = {candidate}, [candidate]
        while pending:
            for peer in adjacency[pending.pop()] - reached:
                reached.add(peer)
                pending.append(peer)
        if required and required <= reached:
            return candidate
    raise ValueError(f"No observer switch reaches the complete baseline L2 segment for VLAN {vlan}")


def make_plan(directory, vlans=None, observer_switch_name=None):
    bundle = ConfigBundle.load(directory)
    validate_bundle(bundle)
    model = SemanticModel.build(bundle)
    selected = sorted(set(vlans) if vlans else model.routed_vlans)
    if not selected or not set(selected) <= model.routed_vlans:
        raise ValueError("Select routed VLANs present in this configuration")
    used = {IPv4Interface(node["ip"]).ip for node in bundle.network["nodes"] if node.get("ip")}
    used.update(IPv4Interface(ref.ip).ip for ref in model.router_vlans)
    used.update(IPv4Interface(link[f"{end}_ip"]).ip for link in bundle.links["links"]
                for end in ("node1", "node2") if link.get(f"{end}_ip"))
    sources = []
    for vlan in selected:
        refs = [ref for ref in model.router_vlans if ref.vlan == vlan]
        if len(refs) != 1:
            raise ValueError(f"VLAN {vlan} needs exactly one IPv4 gateway")
        gateway = IPv4Interface(refs[0].ip)
        if gateway.network.prefixlen > 30:
            raise ValueError(f"VLAN {vlan} needs space for a dedicated observer address")
        address = next((IPv4Address(value) for value in range(
            int(gateway.network.broadcast_address) - 1,
            max(int(gateway.network.network_address), int(gateway.network.broadcast_address) - 1025), -1)
            if IPv4Address(value) not in used), None)
        if address is None:
            raise ValueError(f"No free observer address in VLAN {vlan}")
        used.add(address)
        sources.append({"name": f"scan{vlan}", "vlan": vlan, "interface": f"sv{vlan}",
                        "switch_interface": f"nf{vlan}",
                        "address": f"{address}/{gateway.network.prefixlen}",
                        "gateway": str(gateway.ip),
                        "switch": observer_switch(model, vlan, observer_switch_name)})
    if {source["name"] for source in sources} & set(model.node_by_name):
        raise ValueError("Configuration uses reserved scanner worker names")
    original_interfaces = {link[f"{end}_interface"] for link in bundle.links["links"]
                           for end in ("node1", "node2") if f"{end}_interface" in link}
    worker_interfaces = {source[key] for source in sources for key in ("interface", "switch_interface")}
    if original_interfaces & worker_interfaces:
        raise ValueError("Configuration uses reserved scanner interface names")
    targets = []
    subnets = {source["vlan"]: IPv4Interface(source["address"]).network for source in sources}
    for name in sorted(model.hosts):
        memberships = model.host_vlans.get(name, set())
        if not memberships & set(selected):
            continue
        if len(memberships) != 1:
            raise ValueError(f"Host {name} has ambiguous VLAN membership")
        vlan = next(iter(memberships))
        interface = model.host_interface(name)
        if interface is None or interface.ip not in subnets[vlan]:
            raise ValueError(f"Baseline host {name} is outside its VLAN subnet")
        targets.append({"name": name, "ip": str(interface.ip), "vlan": vlan,
                        "tcp_ports": sorted(model.services_by_host.get(name, {}).get("tcp", []))})
    ports = sorted({port for target in targets for port in target["tcp_ports"]}) or [80, 443]
    if len(ports) > 64 or any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
        raise ValueError("Inventory supports up to 64 TCP ports from 1 through 65535")
    return {"format_version": 1, "baseline_hash": bundle.baseline_hash(),
            "intent_directory": str(Path(directory).resolve()),
            "observer_mode": "distributed_access_ports", "sources": sources,
            "targets": targets, "tcp_ports": ports, "policy": bundle.policy,
            "scope": "IPv4 TCP from dedicated per-VLAN observer IPs; named-host exceptions are not covered",
            "warnings": ["Host and service declarations seed inventory; they are not observations.",
                         "Full topology is built; probe jobs are split to preserve v1 worker bounds."]}
