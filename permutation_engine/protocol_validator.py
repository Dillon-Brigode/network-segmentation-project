"""Strict schema checks for the optional ``protocol_services`` section.

Discovery in ``model.py`` is tolerant; this module is where malformed or
inconsistent protocol configuration is rejected. Unknown keys are errors so a
misspelled field cannot silently disable a service or a mutation rule.
"""
from __future__ import annotations

import re
from ipaddress import IPv4Network, ip_network
from typing import Any

from .model import PROTOCOL_SERVICES_KEY, SemanticModel

SECTIONS = ("mdns_reflector", "upnp", "igmp_snooping", "igmp_proxy", "nat_reflection")
MULTICAST = IPv4Network("224.0.0.0/4")
SERVICE_TYPE = re.compile(r"^_[A-Za-z0-9][A-Za-z0-9-]*\._(tcp|udp)(\.local)?$")
PORT_SPEC = re.compile(r"^(\d{1,5})(?:-(\d{1,5}))?$")


def _is_int(value: Any) -> bool:
    return type(value) is int


def _is_port(value: Any) -> bool:
    return _is_int(value) and 1 <= value <= 65535


class _Checker:
    def __init__(self, bundle, errors: list[str]):
        self.network = bundle.network
        self.errors = errors
        self.model = SemanticModel.build(bundle)

    def error(self, where: str, message: str) -> None:
        self.errors.append(f"{PROTOCOL_SERVICES_KEY}.{where}: {message}")

    def keys(self, where: str, value: Any, required: set[str], optional: set[str] = frozenset()) -> bool:
        if not isinstance(value, dict):
            self.error(where, "must be an object")
            return False
        for key in sorted(required - value.keys()):
            self.error(where, f"missing required field: {key}")
        for key in sorted(value.keys() - required - optional):
            self.error(where, f"unknown field: {key}")
        return True

    def router(self, where: str, value: Any) -> str | None:
        if not isinstance(value, str) or self.model.node_by_name.get(value, {}).get("type") != "router":
            self.error(where, f"router must name a router node: {value!r}")
            return None
        return value

    def routed_vlan(self, where: str, vlan: Any, router: str | None) -> bool:
        if not _is_int(vlan) or not 1 <= vlan <= 4094:
            self.error(where, f"vlan must be an integer from 1 to 4094: {vlan!r}")
            return False
        if router is None:
            return False
        if not any(ref.vlan == vlan and ref.router_name == router for ref in self.model.router_vlans):
            self.error(where, f"vlan {vlan} is not routed by {router}")
            return False
        return True

    def vlan_list(self, where: str, value: Any, router: str | None, minimum: int) -> list[int]:
        if not isinstance(value, list) or len(value) < minimum:
            self.error(where, f"must be a list of at least {minimum} vlan id(s)")
            return []
        if len(set(map(repr, value))) != len(value):
            self.error(where, "vlan ids must be unique")
        return [vlan for vlan in value if self.routed_vlan(where, vlan, router)]

    def unique_strings(self, where: str, value: Any, minimum: int) -> list[str]:
        if (not isinstance(value, list) or len(value) < minimum
                or any(not isinstance(item, str) or not item for item in value)):
            self.error(where, f"must be a list of at least {minimum} nonempty string(s)")
            return []
        if len(set(value)) != len(value):
            self.error(where, "entries must be unique")
        return value

    def port_spec(self, where: str, value: Any) -> None:
        match = PORT_SPEC.match(value) if isinstance(value, str) else None
        if match is None:
            self.error(where, f"must be a port or port range string like '80' or '1024-2048': {value!r}")
            return
        low = int(match.group(1))
        high = int(match.group(2)) if match.group(2) is not None else low
        if not (0 <= low <= high <= 65535):
            self.error(where, f"port range must satisfy 0 <= low <= high <= 65535: {value!r}")

    # Sections -----------------------------------------------------------

    def mdns_reflector(self, value: Any) -> None:
        where = "mdns_reflector"
        if not self.keys(where, value, {"router", "vlans"}, {"reflect_filters"}):
            return
        router = self.router(where, value.get("router"))
        # Reflecting needs at least two VLANs to bridge.
        self.vlan_list(f"{where}.vlans", value.get("vlans"), router, 2)
        if "reflect_filters" in value:
            # An empty list is ambiguous across Avahi versions; omit the
            # field to mean "reflect every service type".
            for item in self.unique_strings(f"{where}.reflect_filters", value["reflect_filters"], 1):
                if not SERVICE_TYPE.match(item):
                    self.error(f"{where}.reflect_filters", f"invalid DNS-SD service type: {item!r}")

    def upnp(self, value: Any) -> None:
        where = "upnp"
        if not self.keys(where, value, {"router", "secure_mode", "permissions"}):
            return
        router = self.router(where, value.get("router"))
        if not isinstance(value.get("secure_mode"), bool):
            self.error(where, "secure_mode must be a boolean")
        permissions = value.get("permissions")
        if not isinstance(permissions, list) or not permissions:
            self.error(f"{where}.permissions", "must be a nonempty list")
            return
        for index, entry in enumerate(permissions):
            item = f"{where}.permissions[{index}]"
            if not self.keys(item, entry, {"action", "vlan", "external_ports", "internal_ports"}):
                continue
            if entry.get("action") not in ("allow", "deny"):
                self.error(item, f"action must be allow or deny: {entry.get('action')!r}")
            # null means "any client"; otherwise the client VLAN's subnet.
            if entry.get("vlan") is not None:
                self.routed_vlan(item, entry["vlan"], router)
            self.port_spec(f"{item}.external_ports", entry.get("external_ports"))
            self.port_spec(f"{item}.internal_ports", entry.get("internal_ports"))

    def igmp_snooping(self, value: Any) -> None:
        where = "igmp_snooping"
        if not self.keys(where, value, {"switches", "flood_hosts"}):
            return
        switches = self.unique_strings(f"{where}.switches", value.get("switches"), 1)
        for name in switches:
            if name not in self.model.switches:
                self.error(f"{where}.switches", f"not a switch node: {name!r}")
        for name in self.unique_strings(f"{where}.flood_hosts", value.get("flood_hosts"), 0):
            port = self.model.access_port_for_host(name) if name in self.model.hosts else None
            if port is None:
                self.error(f"{where}.flood_hosts", f"must name a host with exactly one access port: {name!r}")
            elif port.switch_name not in switches:
                self.error(f"{where}.flood_hosts",
                           f"{name} is attached to {port.switch_name}, which does not have snooping enabled")

    def igmp_proxy(self, value: Any) -> None:
        where = "igmp_proxy"
        if not self.keys(where, value, {"router", "upstream_vlan", "downstream"}):
            return
        router = self.router(where, value.get("router"))
        upstream = value.get("upstream_vlan")
        self.routed_vlan(f"{where}.upstream_vlan", upstream, router)
        downstream = value.get("downstream")
        if not isinstance(downstream, list) or not downstream:
            self.error(f"{where}.downstream", "must be a nonempty list")
            return
        seen: set[int] = set()
        for index, entry in enumerate(downstream):
            item = f"{where}.downstream[{index}]"
            if not self.keys(item, entry, {"vlan"}, {"whitelist"}):
                continue
            vlan = entry.get("vlan")
            if self.routed_vlan(item, vlan, router):
                if vlan == upstream:
                    self.error(item, f"vlan {vlan} cannot be both upstream and downstream")
                if vlan in seen:
                    self.error(item, f"duplicate downstream vlan: {vlan}")
                seen.add(vlan)
            if "whitelist" in entry:
                for group in self.unique_strings(f"{item}.whitelist", entry["whitelist"], 1):
                    try:
                        network = ip_network(group, strict=True)
                    except ValueError:
                        self.error(f"{item}.whitelist", f"invalid IPv4 network: {group!r}")
                        continue
                    if network.version != 4 or not network.subnet_of(MULTICAST):
                        self.error(f"{item}.whitelist", f"not an IPv4 multicast range: {group!r}")

    def nat_reflection(self, value: Any) -> None:
        where = "nat_reflection"
        if not isinstance(value, list):
            self.error(where, "must be a list")
            return
        listeners: set[tuple[Any, Any]] = set()
        for index, entry in enumerate(value):
            item = f"{where}[{index}]"
            if not self.keys(item, entry, {"router", "protocol", "external_port", "backend",
                                           "backend_port", "source_vlans"}):
                continue
            router = self.router(item, entry.get("router"))
            protocol = entry.get("protocol")
            if protocol not in ("tcp", "udp"):
                self.error(item, f"protocol must be tcp or udp: {protocol!r}")
            external = entry.get("external_port")
            if not _is_port(external):
                self.error(item, f"external_port must be an integer from 1 to 65535: {external!r}")
            elif (router, protocol, external) in listeners:
                self.error(item, f"duplicate external listener {protocol}/{external} on {router}")
            listeners.add((router, protocol, external))
            backend_port = entry.get("backend_port")
            if not _is_port(backend_port):
                self.error(item, f"backend_port must be an integer from 1 to 65535: {backend_port!r}")
            backend = entry.get("backend")
            if backend not in self.model.hosts or self.model.host_interface(backend) is None:
                self.error(item, f"backend must name a host with an IPv4 address: {backend!r}")
            else:
                # The backend must actually offer the translated service, and
                # be reachable from the router performing the translation.
                ports = self.model.services_by_host.get(backend, {}).get(protocol, set())
                if _is_port(backend_port) and backend_port not in ports:
                    self.error(item, f"{backend} does not declare a {protocol} service on port {backend_port}")
                backend_vlans = self.model.host_vlans.get(backend, set())
                if router is not None and not any(
                        ref.vlan in backend_vlans and ref.router_name == router
                        for ref in self.model.router_vlans):
                    self.error(item, f"{backend} is not in a vlan routed by {router}")
            self.vlan_list(f"{item}.source_vlans", entry.get("source_vlans"), router, 1)


def validate_protocol_services(bundle, errors: list[str]) -> None:
    """Append ``protocol_services`` schema errors to ``errors``."""
    if PROTOCOL_SERVICES_KEY not in bundle.network:
        return
    section = bundle.network[PROTOCOL_SERVICES_KEY]
    checker = _Checker(bundle, errors)
    if not isinstance(section, dict):
        checker.error("section", "must be an object")
        return
    for key in sorted(section.keys() - set(SECTIONS)):
        checker.error("section", f"unknown section: {key}")
    for name in SECTIONS:
        if name in section:
            getattr(checker, name)(section[name])
