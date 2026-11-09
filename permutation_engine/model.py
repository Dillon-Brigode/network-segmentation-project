from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv4Network
from pathlib import Path
from typing import Any


CONFIG_FILES = ("network.json", "links.json", "policies.json")

# Optional top-level network.json section describing protocol services whose
# scope is not expressed by links or firewall policy (mDNS, UPnP, IGMP, NAT).
# Living inside network.json keeps baseline hashes unchanged when it is absent.
PROTOCOL_SERVICES_KEY = "protocol_services"
PROTOCOL_SERVICES_PATH = f"/{PROTOCOL_SERVICES_KEY}"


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


def _int_tuple(value: Any) -> tuple[int, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if type(item) is int)


def _str_tuple(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, str))


def _optional_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


@dataclass(frozen=True)
class MdnsReflectorRef:
    """An mDNS reflector bridging the listed VLANs.

    ``reflect_filters`` is None when no service-type allowlist is configured,
    meaning every service type is reflected.
    """

    router: str | None
    vlans: tuple[int, ...]
    reflect_filters: tuple[str, ...] | None

    path = f"{PROTOCOL_SERVICES_PATH}/mdns_reflector"


@dataclass(frozen=True)
class UpnpPermissionRef:
    """One first-match MiniUPnPd permission line.

    ``vlan`` is the requesting client VLAN; None matches every client.
    """

    index: int
    action: str
    vlan: int | None
    external_ports: str
    internal_ports: str

    @property
    def path(self) -> str:
        return f"{UpnpRef.path}/permissions/{self.index}"


@dataclass(frozen=True)
class UpnpRef:
    router: str | None
    secure_mode: bool | None
    permissions: tuple[UpnpPermissionRef, ...]

    path = f"{PROTOCOL_SERVICES_PATH}/upnp"


@dataclass(frozen=True)
class IgmpSnoopingRef:
    """Switches with IGMP snooping enabled.

    ``flood_hosts`` names hosts whose access port is forced to flood multicast
    regardless of group membership.
    """

    switches: tuple[str, ...]
    flood_hosts: tuple[str, ...]

    path = f"{PROTOCOL_SERVICES_PATH}/igmp_snooping"


@dataclass(frozen=True)
class IgmpDownstreamRef:
    index: int
    vlan: int
    whitelist: tuple[str, ...]

    @property
    def path(self) -> str:
        return f"{IgmpProxyRef.path}/downstream/{self.index}"


@dataclass(frozen=True)
class IgmpProxyRef:
    router: str | None
    upstream_vlan: int | None
    downstream: tuple[IgmpDownstreamRef, ...]

    path = f"{PROTOCOL_SERVICES_PATH}/igmp_proxy"

    @property
    def downstream_vlans(self) -> tuple[int, ...]:
        return tuple(entry.vlan for entry in self.downstream)


@dataclass(frozen=True)
class NatReflectionRef:
    """A hairpin/reflection DNAT from the router's external address."""

    index: int
    router: str | None
    protocol: str | None
    external_port: int | None
    backend: str | None
    backend_port: int | None
    source_vlans: tuple[int, ...]

    @property
    def path(self) -> str:
        return f"{PROTOCOL_SERVICES_PATH}/nat_reflection/{self.index}"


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
    mdns_reflector: MdnsReflectorRef | None = None
    upnp: UpnpRef | None = None
    igmp_snooping: IgmpSnoopingRef | None = None
    igmp_proxy: IgmpProxyRef | None = None
    nat_reflections: list[NatReflectionRef] = field(default_factory=list)

    @property
    def has_protocol_services(self) -> bool:
        return any((self.mdns_reflector, self.upnp, self.igmp_snooping,
                    self.igmp_proxy, self.nat_reflections))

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

        model._discover_protocol_services()
        return model

    def _discover_protocol_services(self) -> None:
        # Discovery is tolerant like the rest of the model: malformed entries
        # are skipped here and reported by the validator.
        section = self.bundle.network.get(PROTOCOL_SERVICES_KEY)
        if not isinstance(section, dict):
            return

        mdns = section.get("mdns_reflector")
        if isinstance(mdns, dict):
            filters = mdns.get("reflect_filters")
            self.mdns_reflector = MdnsReflectorRef(
                _optional_str(mdns.get("router")),
                _int_tuple(mdns.get("vlans")),
                _str_tuple(filters) if "reflect_filters" in mdns else None,
            )

        upnp = section.get("upnp")
        if isinstance(upnp, dict):
            permissions = []
            raw_permissions = upnp.get("permissions")
            if isinstance(raw_permissions, list):
                for index, entry in enumerate(raw_permissions):
                    if not isinstance(entry, dict):
                        continue
                    action = entry.get("action")
                    vlan = entry.get("vlan")
                    external = entry.get("external_ports")
                    internal = entry.get("internal_ports")
                    if action not in ("allow", "deny"):
                        continue
                    if vlan is not None and type(vlan) is not int:
                        continue
                    if not isinstance(external, str) or not isinstance(internal, str):
                        continue
                    permissions.append(
                        UpnpPermissionRef(index, action, vlan, external, internal)
                    )
            secure_mode = upnp.get("secure_mode")
            self.upnp = UpnpRef(
                _optional_str(upnp.get("router")),
                secure_mode if isinstance(secure_mode, bool) else None,
                tuple(permissions),
            )

        snooping = section.get("igmp_snooping")
        if isinstance(snooping, dict):
            self.igmp_snooping = IgmpSnoopingRef(
                _str_tuple(snooping.get("switches")),
                _str_tuple(snooping.get("flood_hosts")),
            )

        proxy = section.get("igmp_proxy")
        if isinstance(proxy, dict):
            downstream = []
            raw_downstream = proxy.get("downstream")
            if isinstance(raw_downstream, list):
                for index, entry in enumerate(raw_downstream):
                    if isinstance(entry, dict) and type(entry.get("vlan")) is int:
                        downstream.append(
                            IgmpDownstreamRef(
                                index, entry["vlan"], _str_tuple(entry.get("whitelist"))
                            )
                        )
            upstream = proxy.get("upstream_vlan")
            self.igmp_proxy = IgmpProxyRef(
                _optional_str(proxy.get("router")),
                upstream if type(upstream) is int else None,
                tuple(downstream),
            )

        reflections = section.get("nat_reflection")
        if isinstance(reflections, list):
            for index, entry in enumerate(reflections):
                if not isinstance(entry, dict):
                    continue
                external = entry.get("external_port")
                backend_port = entry.get("backend_port")
                self.nat_reflections.append(
                    NatReflectionRef(
                        index,
                        _optional_str(entry.get("router")),
                        _optional_str(entry.get("protocol")),
                        external if type(external) is int else None,
                        _optional_str(entry.get("backend")),
                        backend_port if type(backend_port) is int else None,
                        _int_tuple(entry.get("source_vlans")),
                    )
                )

    def vlan_gateway(self, vlan: int) -> RouterVlanRef | None:
        """The first router VLAN interface serving ``vlan``, if routed."""
        for ref in self.router_vlans:
            if ref.vlan == vlan:
                return ref
        return None

    def vlan_subnet(self, vlan: int) -> IPv4Network | None:
        ref = self.vlan_gateway(vlan)
        if ref is None:
            return None
        try:
            return IPv4Interface(ref.ip).network
        except ValueError:
            return None

    def access_port_for_host(self, host: str) -> AccessPortRef | None:
        """The host's access port when it has exactly one."""
        ports = [ref for ref in self.access_ports if ref.peer_name == host]
        return ports[0] if len(ports) == 1 else None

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
