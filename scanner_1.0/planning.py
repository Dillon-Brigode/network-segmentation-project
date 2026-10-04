"""Build an explicit, bounded observer plan from Netfish lab configuration."""
from __future__ import annotations

import ipaddress
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from permutation_engine import ConfigBundle, SemanticModel, validate_bundle


def vlan_action(policy, source_vlan, destination_vlan, port):
    """Expected NEW TCP connection for a dedicated observer IP, not an endpoint."""
    if source_vlan == destination_vlan or "inter_vlan_default_action" not in policy:
        return "allow"
    # Observer IPs are reserved outside all configured host IPs, so none of the
    # compiler's named-source host rules can match these probes.
    for rule in policy.get("vlan_policies", []):
        if (rule["source_vlan"], rule["destination_vlan"]) != (source_vlan, destination_vlan):
            continue
        if rule.get("protocol", "any") not in ("any", "tcp"):
            continue
        ports = rule.get("ports", [rule["port"]] if "port" in rule else None)
        if ports is None or port in ports:
            return rule["action"]
    return policy["inter_vlan_default_action"]


def _switch_reaches(model, start, vlan):
    """Conservative L2 path check: switch trunks only, never through a router."""
    reached = {start}
    changed = True
    while changed:
        changed = False
        for link in model.bundle.links["links"]:
            a, b = link["node1"], link["node2"]
            if a not in model.switches or b not in model.switches:
                continue
            ports = [link.get(f"{end}_switch_port", {}) for end in ("node1", "node2")]
            if not all(p.get("mode") == "trunk" and vlan in p.get("allowed_vlans", []) for p in ports):
                continue
            if (a in reached or b in reached) and not {a, b} <= reached:
                reached.update((a, b))
                changed = True
    required = {p.switch_name for p in model.access_ports if p.vlan == vlan}
    for ref in model.router_vlans:
        if ref.vlan == vlan:
            link = model.bundle.links["links"][ref.link_index]
            other = "node2" if ref.endpoint == "node1" else "node1"
            port = link.get(f"{other}_switch_port", {})
            if port.get("mode") != "trunk" or vlan not in port.get("allowed_vlans", []):
                return False
            required.add(link[other])
    return bool(required) and required <= reached


def make_plan(directory, vlans=None, observer_switch=None, tcp_ports=None):
    bundle = ConfigBundle.load(directory)
    validate_bundle(bundle)
    model = SemanticModel.build(bundle)
    selected = sorted(set(vlans) if vlans else model.routed_vlans)
    if not selected or not set(selected) <= model.routed_vlans:
        raise ValueError("Select routed VLANs present in this configuration; the untagged mutation example is unsupported")
    if len(selected) > 32:
        raise ValueError("Draft limit: at most 32 VLANs per run")
    candidates = [observer_switch] if observer_switch else sorted(model.switches)
    switch = next((s for s in candidates if s in model.switches and all(
        _switch_reaches(model, s, v) for v in selected)), None)
    if switch is None:
        raise ValueError("No single switch has L2 access to all selected VLANs. Use the small network, or select --vlans on one segment; the scanner will not add inter-switch links.")
    reserved = {"observer"} | {f"scan{v}" for v in selected}
    if reserved & set(model.node_by_name):
        raise ValueError("Configuration uses reserved scanner node names: " + ", ".join(sorted(reserved & set(model.node_by_name))))
    used = {ipaddress.IPv4Interface(n["ip"]).ip for n in bundle.network["nodes"] if n.get("ip")}
    used.update(ipaddress.IPv4Interface(r.ip).ip for r in model.router_vlans)
    for link in bundle.links["links"]:
        for end in ("node1", "node2"):
            if link.get(f"{end}_ip"):
                used.add(ipaddress.IPv4Interface(link[f"{end}_ip"]).ip)
    sources = []
    for vlan in selected:
        refs = [r for r in model.router_vlans if r.vlan == vlan]
        if len(refs) != 1:
            raise ValueError(f"VLAN {vlan} needs exactly one IPv4 gateway")
        gateway = ipaddress.IPv4Interface(refs[0].ip)
        if gateway.network.prefixlen > 30:
            raise ValueError("Draft requires subnets with room for a dedicated observer address (/30 or larger)")
        address = next((ipaddress.IPv4Address(i) for i in range(
            int(gateway.network.broadcast_address) - 1,
            max(int(gateway.network.network_address), int(gateway.network.broadcast_address) - 1025), -1)
            if ipaddress.IPv4Address(i) not in used), None)
        if address is None:
            raise ValueError(f"No unused observer address found in VLAN {vlan}")
        used.add(address)
        sources.append({"name": f"scan{vlan}", "vlan": vlan, "interface": f"sv{vlan}",
                        "address": f"{address}/{gateway.network.prefixlen}", "gateway": str(gateway.ip), "switch": switch})
    targets = []
    for name in sorted(model.hosts):
        memberships = model.host_vlans.get(name, set())
        if not memberships & set(selected):
            continue
        if len(memberships) != 1:
            raise ValueError(f"Host {name} has ambiguous access VLAN membership")
        vlan = next(iter(memberships))
        interface = model.host_interface(name)
        source = next(s for s in sources if s["vlan"] == vlan)
        if interface is None or interface.ip not in ipaddress.IPv4Interface(source["address"]).network:
            raise ValueError(f"Baseline host {name} must be in its VLAN gateway subnet")
        targets.append({"name": name, "ip": str(interface.ip), "vlan": vlan,
                        "tcp_ports": sorted(model.services_by_host.get(name, {}).get("tcp", []))})
    if len(targets) > 256:
        raise ValueError("Draft limit: at most 256 target hosts")
    ports = sorted(set(tcp_ports if tcp_ports is not None else [p for t in targets for p in t["tcp_ports"]]))
    if any(type(p) is not int or not 1 <= p <= 65535 for p in ports) or len(ports) > 64:
        raise ValueError("Use at most 64 TCP ports in the range 1..65535")
    if not ports:
        ports = [80, 443]
    return {"format_version": 1, "baseline_hash": bundle.baseline_hash(),
            "intent_directory": str(Path(directory).resolve()), "observer_switch": switch,
            "sources": sources, "targets": targets, "tcp_ports": ports, "policy": bundle.policy,
            "scope": "IPv4 TCP from dedicated observer IPs; named-host policy exceptions are not covered",
            "warnings": ["Names, VLANs, and service declarations are seed inventory, not measured facts.",
                         "Observer addresses are free in the supplied static config; real networks need admin-assigned addresses."]}
