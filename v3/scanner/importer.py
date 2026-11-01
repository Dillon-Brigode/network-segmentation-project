"""Translate Netfish JSON intent into actual-endpoint checks without a lab build."""
import ipaddress
import json
from pathlib import Path

from .catalog import LEGACY_CLASSES
from .model import digest, number, validate


def expected(policy, source, target, source_vlan, target_vlan, protocol, port):
    if source_vlan == target_vlan or "inter_vlan_default_action" not in policy:
        return True
    for section in ("policies", "vlan_policies"):
        for rule in policy.get(section, []):
            if section == "policies":
                match = rule.get("source") == source and rule.get("destination") == target
            else:
                match = rule.get("source_vlan") == source_vlan and rule.get("destination_vlan") == target_vlan
            if not match or rule.get("protocol", "any") not in (protocol, "any"):
                continue
            ports = rule.get("ports", [rule["port"]] if "port" in rule else None)
            if ports is None or port in ports:
                return rule["action"] == "allow"
    return policy["inter_vlan_default_action"] == "allow"


def from_config(directory, inventory, udp_echo=False):
    directory = Path(directory)
    network, links, policy = [json.loads((directory / name).read_text())
                              for name in ("network.json", "links.json", "policies.json")]
    # Fail closed on unknown rule forms instead of silently changing semantics.
    if policy.get("inter_vlan_default_action", "allow") not in ("allow", "deny"):
        raise ValueError("Invalid default action")
    for section in ("policies", "vlan_policies"):
        for rule in policy.get(section, []):
            keys = {"source", "destination"} if section == "policies" else {"source_vlan", "destination_vlan"}
            if not keys <= rule.keys() or rule.get("action") not in ("allow", "deny") or rule.get("protocol", "any") not in ("any", "tcp", "udp", "icmp"):
                raise ValueError("Unsupported Netfish policy rule")
            if not set(rule) <= keys | {"action", "protocol", "port", "ports"}:
                raise ValueError("Unsupported policy rule fields")
            if "port" in rule and "ports" in rule:
                raise ValueError("Use port or ports, not both")
            if "port" in rule or "ports" in rule:
                ports = rule.get("ports", [rule.get("port")])
                if not isinstance(ports, list) or not ports or rule.get("protocol") not in ("tcp", "udp"):
                    raise ValueError("Policy ports require a nonempty TCP/UDP port list")
                for port in ports:
                    number(port, 1, 65535, "policy port", True)
            if section == "vlan_policies":
                for key in keys:
                    number(rule[key], 1, 4094, "VLAN id", True)
                if rule["source_vlan"] == rule["destination_vlan"]:
                    raise ValueError("VLAN policy requires distinct VLANs")
    hosts = {node["name"]: node for node in network["nodes"] if node.get("type") == "host"}
    for rule in policy.get("policies", []):
        if rule["source"] not in hosts or rule["destination"] not in hosts:
            raise ValueError("Policy rule names an unknown host")
    if not isinstance(inventory, dict) or set(inventory) != set(hosts):
        raise ValueError("Endpoint inventory must map every configured host name to its actual transport")
    vlans, interfaces = {}, {}
    for link in links["links"]:
        for end, other in (("node1", "node2"), ("node2", "node1")):
            host = link[end]
            if host in hosts:
                port = link.get(other + "_switch_port", {})
                if port.get("mode") != "access" or host in vlans:
                    raise ValueError("Importer needs exactly one access VLAN per host")
                vlans[host], interfaces[host] = port["vlan"], link[end + "_interface"]
    if set(vlans) != set(hosts):
        raise ValueError("Host access VLAN membership is incomplete")
    endpoints = {name: {"ip": str(ipaddress.IPv4Interface(host["ip"]).ip), "interface": interfaces[name],
                         "transport": inventory[name]} for name, host in hosts.items()}
    checks, omitted = [], []
    for target, host in hosts.items():
        services = set()
        for service in host.get("services", []):
            protocol, port = service.get("protocol", "tcp"), service.get("port")
            if protocol not in ("tcp", "udp") or (protocol == "udp" and not udp_echo):
                omitted.append({"target": target, "protocol": protocol, "port": port,
                                "reason": "UDP requires explicit --udp-echo or a hand-written protocol witness check"})
                continue
            services.add((protocol, port))
        for protocol, port in sorted(services):
            health = f"health-{target}-{protocol}-{port}"
            common = {"kind": protocol, "host": endpoints[target]["ip"], "port": port}
            if protocol == "udp":
                common["echo"] = True
            checks.append(dict(common, id=health, source=target, expect=True))
            for source in hosts:
                if source == target:
                    continue
                checks.append(dict(common, id=f"{source}-{target}-{protocol}-{port}", source=source,
                    expect=expected(policy, source, target, vlans[source], vlans[target], protocol, port),
                    controls=[health], classes=list(LEGACY_CLASSES)))
    return validate({"schema": "netfish.scanner/v3", "endpoints": endpoints, "checks": checks,
        "origin": {"kind": "netfish-json", "configuration_hash": digest([network, links, policy]),
                   "omitted_services": omitted, "coverage_note": "Declared service matrix only. Class tags are candidate behavioral coverage, not proof each mutation is observable."}})
