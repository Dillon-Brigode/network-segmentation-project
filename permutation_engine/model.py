from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from ipaddress import IPv4Interface
from pathlib import Path
from typing import Any


CONFIG_FILES = ("network.json", "links.json", "policies.json")


@dataclass
class ConfigBundle:
    network: dict[str, Any]
    links: dict[str, Any]
    policy: dict[str, Any]
    policy_present: bool = True
    source_dir: Path | None = None

    @classmethod
    def load(cls, directory: str | Path) -> "ConfigBundle":
        directory = Path(directory)
        network_path = directory / "network.json"
        links_path = directory / "links.json"
        policy_path = directory / "policies.json"
        if not network_path.is_file():
            raise FileNotFoundError(f"missing required file: {network_path}")
        if not links_path.is_file():
            raise FileNotFoundError(f"missing required file: {links_path}")
        network = json.loads(network_path.read_text())
        links = json.loads(links_path.read_text())
        policy_present = policy_path.is_file()
        policy = json.loads(policy_path.read_text()) if policy_present else {}
        return cls(network, links, policy, policy_present, directory)

    def clone(self) -> "ConfigBundle":
        return ConfigBundle(
            copy.deepcopy(self.network),
            copy.deepcopy(self.links),
            copy.deepcopy(self.policy),
            self.policy_present,
            self.source_dir,
        )

    def document(self, filename: str) -> dict[str, Any]:
        if filename == "network.json":
            return self.network
        if filename == "links.json":
            return self.links
        if filename == "policies.json":
            return self.policy
        raise KeyError(f"unknown config file: {filename}")

    def baseline_hash(self) -> str:
        payload = {
            "network.json": self.network,
            "links.json": self.links,
        }
        if self.policy_present:
            payload["policies.json"] = self.policy
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def write(self, directory: str | Path) -> None:
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "network.json").write_text(
            json.dumps(self.network, indent=2) + "\n"
        )
        (directory / "links.json").write_text(
            json.dumps(self.links, indent=2) + "\n"
        )
        policy_path = directory / "policies.json"
        if self.policy_present:
            policy_path.write_text(json.dumps(self.policy, indent=2) + "\n")
        elif policy_path.exists():
            policy_path.unlink()


@dataclass(frozen=True)
class AccessPortRef:
    link_index: int
    switch_endpoint: str
    other_endpoint: str
    switch_name: str
    peer_name: str
    vlan: int

    @property
    def path(self) -> str:
        return f"/links/{self.link_index}/{self.switch_endpoint}_switch_port"


@dataclass(frozen=True)
class TrunkRef:
    link_index: int
    switch_endpoint: str
    other_endpoint: str
    switch_name: str
    peer_name: str
    allowed_vlans: tuple[int, ...]

    @property
    def path(self) -> str:
        return f"/links/{self.link_index}/{self.switch_endpoint}_switch_port"


@dataclass(frozen=True)
class RouterVlanRef:
    link_index: int
    endpoint: str
    router_name: str
    interface: str
    entry_index: int
    vlan: int
    ip: str

    @property
    def path(self) -> str:
        return (
            f"/links/{self.link_index}/{self.endpoint}_vlan_interfaces/"
            f"{self.entry_index}"
        )


@dataclass
class SemanticModel:
    bundle: ConfigBundle
    node_by_name: dict[str, dict[str, Any]] = field(default_factory=dict)
    node_index_by_name: dict[str, int] = field(default_factory=dict)
    hosts: list[str] = field(default_factory=list)
    switches: list[str] = field(default_factory=list)
    routers: list[str] = field(default_factory=list)
    access_ports: list[AccessPortRef] = field(default_factory=list)
    trunks: list[TrunkRef] = field(default_factory=list)
    router_vlans: list[RouterVlanRef] = field(default_factory=list)
    vlans: set[int] = field(default_factory=set)
    routed_vlans: set[int] = field(default_factory=set)
    host_vlans: dict[str, set[int]] = field(default_factory=dict)
    hosts_by_vlan: dict[int, set[str]] = field(default_factory=dict)
    services_by_host: dict[str, dict[str, set[int]]] = field(default_factory=dict)
    services_by_vlan: dict[int, dict[str, set[int]]] = field(default_factory=dict)

    @classmethod
    def build(cls, bundle: ConfigBundle) -> "SemanticModel":
        model = cls(bundle=bundle)
        for index, node in enumerate(bundle.network.get("nodes", [])):
            name = node.get("name")
            if not isinstance(name, str):
                continue
            model.node_by_name[name] = node
            model.node_index_by_name[name] = index
            node_type = node.get("type")
            if node_type == "host":
                model.hosts.append(name)
            elif node_type == "switch":
                model.switches.append(name)
            elif node_type == "router":
                model.routers.append(name)

        for link_index, link in enumerate(bundle.links.get("links", [])):
            for endpoint, other_endpoint in (("node1", "node2"), ("node2", "node1")):
                switch_config = link.get(f"{endpoint}_switch_port")
                if isinstance(switch_config, dict):
                    mode = switch_config.get("mode")
                    switch_name = link.get(endpoint)
                    peer_name = link.get(other_endpoint)
                    if mode == "access" and isinstance(switch_config.get("vlan"), int):
                        vlan = switch_config["vlan"]
                        model.vlans.add(vlan)
                        ref = AccessPortRef(
                            link_index,
                            endpoint,
                            other_endpoint,
                            switch_name,
                            peer_name,
                            vlan,
                        )
                        model.access_ports.append(ref)
                        if model.node_by_name.get(peer_name, {}).get("type") == "host":
                            model.host_vlans.setdefault(peer_name, set()).add(vlan)
                            model.hosts_by_vlan.setdefault(vlan, set()).add(peer_name)
                    elif mode == "trunk" and isinstance(
                        switch_config.get("allowed_vlans"), list
                    ):
                        allowed = tuple(
                            vlan
                            for vlan in switch_config["allowed_vlans"]
                            if isinstance(vlan, int)
                        )
                        model.vlans.update(allowed)
                        model.trunks.append(
                            TrunkRef(
                                link_index,
                                endpoint,
                                other_endpoint,
                                switch_name,
                                peer_name,
                                allowed,
                            )
                        )

                vlan_entries = link.get(f"{endpoint}_vlan_interfaces", [])
                if isinstance(vlan_entries, list):
                    for entry_index, entry in enumerate(vlan_entries):
                        if not isinstance(entry, dict):
                            continue
                        vlan = entry.get("vlan")
                        ip = entry.get("ip")
                        interface = link.get(f"{endpoint}_interface")
                        router_name = link.get(endpoint)
                        if not isinstance(vlan, int) or not isinstance(ip, str):
                            continue
                        if not isinstance(interface, str):
                            continue
                        model.vlans.add(vlan)
                        model.routed_vlans.add(vlan)
                        model.router_vlans.append(
                            RouterVlanRef(
                                link_index,
                                endpoint,
                                router_name,
                                interface,
                                entry_index,
                                vlan,
                                ip,
                            )
                        )

        for rule in bundle.policy.get("vlan_policies", []):
            if not isinstance(rule, dict):
                continue
            for key in ("source_vlan", "destination_vlan"):
                if isinstance(rule.get(key), int):
                    model.vlans.add(rule[key])

        for host in model.hosts:
            services: dict[str, set[int]] = {}
            node = model.node_by_name[host]
            for service in node.get("services", []):
                if not isinstance(service, dict):
                    continue
                protocol = service.get("protocol")
                port = service.get("port")
                if protocol in ("tcp", "udp") and isinstance(port, int):
                    if 1 <= port <= 65535:
                        services.setdefault(protocol, set()).add(port)
            model.services_by_host[host] = services
            for vlan in model.host_vlans.get(host, set()):
                by_protocol = model.services_by_vlan.setdefault(vlan, {})
                for protocol, ports in services.items():
                    by_protocol.setdefault(protocol, set()).update(ports)

        return model

    def candidate_hosts_for_peer(self, host: str) -> list[str]:
        same_vlan: set[str] = set()
        for vlan in self.host_vlans.get(host, set()):
            same_vlan.update(self.hosts_by_vlan.get(vlan, set()))
        same_vlan.discard(host)
        if same_vlan:
            return sorted(same_vlan)
        return sorted(candidate for candidate in self.hosts if candidate != host)

    def host_interface(self, host: str) -> IPv4Interface | None:
        node = self.node_by_name.get(host, {})
        value = node.get("ip")
        if not isinstance(value, str):
            return None
        try:
            return IPv4Interface(value)
        except ValueError:
            return None
