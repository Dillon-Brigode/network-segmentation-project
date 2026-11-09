from __future__ import annotations

import importlib.util
from functools import lru_cache
from ipaddress import IPv4Interface
from pathlib import Path
from typing import Callable

from .model import ConfigBundle
from .protocol_validator import validate_protocol_services


class ConfigValidationError(ValueError):
    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("; ".join(errors))


@lru_cache(maxsize=1)
def _policy_compiler() -> Callable:
    path = (
        Path(__file__).resolve().parents[1]
        / "examples"
        / "mutation-setup-test"
        / "network_policy.py"
    )
    spec = importlib.util.spec_from_file_location("netfish_network_policy", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load policy compiler from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.compile_policy


def validate_bundle(bundle: ConfigBundle) -> None:
    errors: list[str] = []
    nodes = bundle.network.get("nodes")
    links = bundle.links.get("links")
    if not isinstance(nodes, list):
        errors.append("network.json nodes must be a list")
        nodes = []
    if not isinstance(links, list):
        errors.append("links.json links must be a list")
        links = []

    node_by_name = {}
    node_names = set()
    host_addresses = set()
    for index, node in enumerate(nodes):
        if not isinstance(node, dict):
            errors.append(f"network node {index} must be an object")
            continue
        name = node.get("name")
        node_type = node.get("type")
        if not isinstance(name, str) or not name:
            errors.append(f"network node {index} requires a nonempty name")
            continue
        if name in node_names:
            errors.append(f"duplicate node name: {name}")
        node_names.add(name)
        node_by_name[name] = node
        if node_type not in ("host", "switch", "router"):
            errors.append(f"{name}: unsupported node type: {node_type}")
        if node_type == "host" and "ip" in node and node["ip"] is not None:
            try:
                address = IPv4Interface(node["ip"])
            except (ValueError, TypeError):
                errors.append(f"{name}: host ip must be a valid IPv4 interface")
            else:
                if address.ip in host_addresses:
                    errors.append(f"duplicate host IPv4 address: {address.ip}")
                host_addresses.add(address.ip)

    interfaces_by_node: dict[str, set[str]] = {}
    ports_by_node: dict[str, set[int]] = {}
    for link_index, link in enumerate(links):
        if not isinstance(link, dict):
            errors.append(f"link {link_index} must be an object")
            continue
        for endpoint in ("node1", "node2"):
            node_name = link.get(endpoint)
            if node_name not in node_by_name:
                errors.append(f"link {link_index}: unknown {endpoint}: {node_name}")
                continue
            interface_key = f"{endpoint}_interface"
            if interface_key in link:
                interface = link[interface_key]
                if not isinstance(interface, str) or not interface:
                    errors.append(f"link {link_index}: {interface_key} must be a string")
                else:
                    seen = interfaces_by_node.setdefault(node_name, set())
                    if interface in seen:
                        errors.append(f"{node_name}: duplicate interface name: {interface}")
                    seen.add(interface)
            port_key = f"{endpoint}_port"
            if port_key in link:
                port = link[port_key]
                if not isinstance(port, int) or port < 0:
                    errors.append(f"link {link_index}: {port_key} must be a nonnegative integer")
                else:
                    seen_ports = ports_by_node.setdefault(node_name, set())
                    if port in seen_ports:
                        errors.append(f"{node_name}: duplicate link port: {port}")
                    seen_ports.add(port)

            switch_config = link.get(f"{endpoint}_switch_port")
            if switch_config is not None:
                if node_by_name.get(node_name, {}).get("type") != "switch":
                    errors.append(
                        f"link {link_index}: {endpoint}_switch_port requires a switch"
                    )
                if not isinstance(switch_config, dict):
                    errors.append(f"link {link_index}: switch port config must be an object")
                else:
                    mode = switch_config.get("mode")
                    if mode == "access":
                        vlan = switch_config.get("vlan")
                        if type(vlan) is not int or not 1 <= vlan <= 4094:
                            errors.append(
                                f"link {link_index}: access vlan must be an integer from 1 to 4094"
                            )
                    elif mode == "trunk":
                        allowed = switch_config.get("allowed_vlans")
                        if not isinstance(allowed, list) or not allowed:
                            errors.append(
                                f"link {link_index}: trunk requires a nonempty allowed_vlans list"
                            )
                        elif any(
                            type(vlan) is not int or not 1 <= vlan <= 4094
                            for vlan in allowed
                        ):
                            errors.append(
                                f"link {link_index}: trunk vlan ids must be integers from 1 to 4094"
                            )
                        elif len(set(allowed)) != len(allowed):
                            errors.append(f"link {link_index}: trunk vlan ids must be unique")
                    else:
                        errors.append(f"link {link_index}: unsupported switch port mode: {mode}")
                    if interface_key not in link:
                        errors.append(
                            f"link {link_index}: switch port config requires {interface_key}"
                        )

            vlan_entries = link.get(f"{endpoint}_vlan_interfaces")
            if vlan_entries is not None:
                if node_by_name.get(node_name, {}).get("type") != "router":
                    errors.append(
                        f"link {link_index}: {endpoint}_vlan_interfaces requires a router"
                    )
                if not isinstance(vlan_entries, list):
                    errors.append(f"link {link_index}: vlan interfaces must be a list")
                    continue
                if f"{endpoint}_ip" in link:
                    errors.append(
                        f"link {link_index}: router parent ip cannot be used with vlan interfaces"
                    )
                interface = link.get(interface_key)
                if not isinstance(interface, str):
                    errors.append(
                        f"link {link_index}: vlan interfaces require {interface_key}"
                    )
                    continue
                local_vlans = set()
                for entry_index, entry in enumerate(vlan_entries):
                    if not isinstance(entry, dict):
                        errors.append(
                            f"link {link_index}: vlan interface {entry_index} must be an object"
                        )
                        continue
                    vlan = entry.get("vlan")
                    if type(vlan) is not int or not 1 <= vlan <= 4094:
                        errors.append(
                            f"link {link_index}: router vlan id must be an integer from 1 to 4094"
                        )
                    elif vlan in local_vlans:
                        errors.append(f"link {link_index}: duplicate router vlan id: {vlan}")
                    else:
                        local_vlans.add(vlan)
                    ip = entry.get("ip")
                    try:
                        IPv4Interface(ip)
                    except (ValueError, TypeError):
                        errors.append(
                            f"link {link_index}: vlan interface {entry_index} requires a valid IPv4 interface"
                        )
                    if isinstance(vlan, int) and len(f"{interface}.{vlan}") > 15:
                        errors.append(
                            f"link {link_index}: vlan interface name is longer than 15 characters"
                        )

    if not errors:
        # Cross-references need structurally sound nodes and links first.
        validate_protocol_services(bundle, errors)

    if errors:
        raise ConfigValidationError(errors)

    try:
        _policy_compiler()(bundle.network, bundle.links, bundle.policy)
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigValidationError([f"policy compiler rejected config: {exc}"]) from exc
