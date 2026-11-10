"""Predict dedicated-observer TCP reachability from a lab configuration alone.

The model answers one question for every planned probe: if the network were
built exactly as this configuration describes, would a NEW TCP connection
along the cell succeed, and would the local service control succeed? It reads
only the configuration bundle and the frozen observer plan. It never looks at
scanner observations or verifier verdicts, which keeps the expected-effect
labels derived from it independent of the detector being evaluated.

The predictions rest on explicit assumptions about the Mininet/OVS/Linux
builder used by the scanners; see ``ASSUMPTIONS``. A prediction carries the
reasons for a failed path so a reader can audit it against the configuration.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Interface
from typing import Any

from permutation_engine import ConfigBundle

from .policy import decide

ASSUMPTIONS = (
    "OVS access ports carry one untagged VLAN and drop tagged frames; trunk ports carry "
    "only their allowed VLANs tagged and drop untagged frames; a switch port without a "
    "switch_port entry trunks every tagged VLAN.",
    "Router VLAN subinterfaces send and receive tagged frames; the router holds only its "
    "connected routes and forwards by longest prefix match.",
    "A host answers ARP for its own address, replies directly to peers inside its configured "
    "prefix, and otherwise uses its default gateway, which must be the router address on "
    "the host's actual VLAN segment.",
    "Hosts do not forward; a gateway that is another host or an unused address loses traffic.",
    "Established/related traffic is accepted, so only the SYN direction is policy-checked, "
    "using the router interfaces the SYN enters and leaves.",
    "Services listen on the configured host address; the lab refuses to start when a planned "
    "target address changed.",
)

PASS_VERDICTS = frozenset({"expected_reachability", "consistent_with_deny"})


@dataclass(frozen=True)
class PortMode:
    """How an OVS switch port tags traffic: access, trunk, all (unconfigured), or none."""
    kind: str
    vlan: int | None = None
    allowed: frozenset[int] = frozenset()

    def carries(self, vlan: int, tagged: bool) -> bool:
        if self.kind == "access":
            return not tagged and vlan == self.vlan
        if self.kind == "trunk":
            return tagged and vlan in self.allowed
        if self.kind == "all":
            return tagged
        return False

    def describe(self) -> str:
        if self.kind == "access":
            return f"access VLAN {self.vlan}"
        if self.kind == "trunk":
            return "trunk " + ",".join(map(str, sorted(self.allowed)))
        return "unconfigured trunk" if self.kind == "all" else "invalid port"


def port_mode(config: Any) -> PortMode:
    if config is None:
        return PortMode("all")
    if not isinstance(config, dict):
        return PortMode("none")
    mode = config.get("mode")
    if mode == "access" and type(config.get("vlan")) is int:
        return PortMode("access", config["vlan"])
    if mode == "trunk" and isinstance(config.get("allowed_vlans"), list):
        return PortMode("trunk", None, frozenset(v for v in config["allowed_vlans"] if type(v) is int))
    return PortMode("none")


def link_carries(first: PortMode, second: PortMode, vlan: int) -> bool:
    """Two switch ports exchange a VLAN only in the same tagging form."""
    return any(first.carries(vlan, tagged) and second.carries(vlan, tagged) for tagged in (True, False))


@dataclass(frozen=True)
class RouterInterface:
    router: str
    vlan: int
    interface: IPv4Interface
    switch: str | None
    port: PortMode

    @property
    def carried(self) -> bool:
        return self.switch is not None and self.port.carries(self.vlan, True)


@dataclass(frozen=True)
class HostAttachment:
    host: str
    interface: IPv4Interface | None
    gateway: IPv4Address | None
    switch: str | None
    vlan: int | None
    problems: tuple[str, ...] = ()


@dataclass(frozen=True)
class Observer:
    """A dedicated per-VLAN scanner worker as described by the frozen plan."""
    name: str
    vlan: int
    interface: IPv4Interface
    gateway: IPv4Address
    switch: str | None

    @property
    def ip(self) -> IPv4Address:
        return self.interface.ip

    @classmethod
    def from_plan(cls, source: dict[str, Any], plan: dict[str, Any]) -> "Observer":
        return cls(source["name"], source["vlan"], IPv4Interface(source["address"]),
                   IPv4Address(source["gateway"]), source.get("switch") or plan.get("observer_switch"))


@dataclass
class PathPrediction:
    reachable: bool
    action: str | None = None
    in_vlan: int | None = None
    out_vlan: int | None = None
    reasons: list[str] = field(default_factory=list)


def _gateway(route: Any) -> IPv4Address | None:
    if not isinstance(route, str):
        return None
    parts = route.split()
    if len(parts) < 2 or parts[0] != "via":
        return None
    try:
        return IPv4Address(parts[1])
    except ValueError:
        return None


class ForwardingModel:
    """Layer-2 segments, router interfaces, host attachments, and policy for one bundle."""

    def __init__(self, bundle: ConfigBundle):
        self.bundle = bundle
        self.types: dict[str, str | None] = {}
        self.host_nodes: dict[str, dict[str, Any]] = {}
        for node in bundle.network.get("nodes", []):
            if isinstance(node, dict) and isinstance(node.get("name"), str):
                self.types[node["name"]] = node.get("type")
                if node.get("type") == "host":
                    self.host_nodes[node["name"]] = node
        self.switches = {name for name, kind in self.types.items() if kind == "switch"}
        self.edges: list[tuple[str, str, PortMode, PortMode]] = []
        self.router_interfaces: list[RouterInterface] = []
        self._attachments: dict[str, list[tuple[str, PortMode]]] = {}
        for link in bundle.links.get("links", []):
            if not isinstance(link, dict):
                continue
            ends = {}
            for end in ("node1", "node2"):
                name = link.get(end)
                ends[end] = port_mode(link.get(f"{end}_switch_port")) if self.types.get(name) == "switch" else None
            first, second = link.get("node1"), link.get("node2")
            if ends["node1"] is not None and ends["node2"] is not None:
                self.edges.append((first, second, ends["node1"], ends["node2"]))
            for end, other in (("node1", "node2"), ("node2", "node1")):
                name, peer = link.get(end), link.get(other)
                if self.types.get(name) == "host" and ends[other] is not None:
                    self._attachments.setdefault(name, []).append((peer, ends[other]))
                entries = link.get(f"{end}_vlan_interfaces")
                if self.types.get(name) == "router" and isinstance(entries, list):
                    for entry in entries:
                        if not isinstance(entry, dict) or type(entry.get("vlan")) is not int:
                            continue
                        try:
                            address = IPv4Interface(entry.get("ip"))
                        except (TypeError, ValueError):
                            continue
                        self.router_interfaces.append(RouterInterface(
                            name, entry["vlan"], address,
                            peer if ends[other] is not None else None,
                            ends[other] or PortMode("none")))
        self.router_addresses = {str(ri.interface.ip): ri for ri in self.router_interfaces}
        self.host_addresses: dict[str, str] = {}
        self._host_by_ip: dict[str, str] = {}
        for name, node in self.host_nodes.items():
            try:
                ip = str(IPv4Interface(node.get("ip")).ip)
            except (TypeError, ValueError):
                continue
            self.host_addresses[name] = ip
            self._host_by_ip.setdefault(ip, name)
        self._components: dict[int, dict[str, int]] = {}

    # Layer 2 -----------------------------------------------------------------

    def _vlan_components(self, vlan: int) -> dict[str, int]:
        components = self._components.get(vlan)
        if components is None:
            parent = {switch: switch for switch in self.switches}

            def find(node):
                while parent[node] != node:
                    parent[node] = parent[parent[node]]
                    node = parent[node]
                return node

            for first, second, mode_a, mode_b in self.edges:
                if first in parent and second in parent and link_carries(mode_a, mode_b, vlan):
                    parent[find(first)] = find(second)
            roots = {}
            components = {}
            for switch in self.switches:
                root = find(switch)
                components[switch] = roots.setdefault(root, len(roots))
            self._components[vlan] = components
        return components

    def l2_connected(self, vlan: int, first: str | None, second: str | None) -> bool:
        if first not in self.switches or second not in self.switches:
            return False
        components = self._vlan_components(vlan)
        return components[first] == components[second]

    # Layer 3 -----------------------------------------------------------------

    def router_interface(self, vlan: int) -> RouterInterface | None:
        for ri in self.router_interfaces:
            if ri.vlan == vlan:
                return ri
        return None

    def route(self, destination: str | IPv4Address) -> tuple[RouterInterface | None, bool]:
        """Longest-prefix match over connected routes; the flag marks a tie."""
        destination = IPv4Address(destination)
        candidates = [ri for ri in self.router_interfaces if destination in ri.interface.network]
        if not candidates:
            return None, False
        longest = max(ri.interface.network.prefixlen for ri in candidates)
        best = [ri for ri in candidates if ri.interface.network.prefixlen == longest]
        return best[0], len({ri.vlan for ri in best}) > 1

    def host_by_ip(self, ip: str | IPv4Address) -> str | None:
        return self._host_by_ip.get(str(ip))

    def host_attachment(self, host: str) -> HostAttachment:
        node = self.host_nodes.get(host, {})
        problems = []
        try:
            interface = IPv4Interface(node.get("ip"))
        except (TypeError, ValueError):
            interface = None
            problems.append(f"{host} has no valid IPv4 interface")
        gateway = _gateway(node.get("default_route"))
        attachments = self._attachments.get(host, [])
        switch = vlan = None
        if len(attachments) != 1:
            problems.append(f"{host} has {len(attachments)} switch attachments; one access port is required")
        else:
            switch, mode = attachments[0]
            if mode.kind == "access":
                vlan = mode.vlan
            else:
                problems.append(f"{host} is attached to {switch} through a {mode.describe()} port, so its untagged frames are dropped")
        return HostAttachment(host, interface, gateway, switch, vlan, tuple(problems))

    # Paths -------------------------------------------------------------------

    def _segment_reaches_router(self, vlan: int, switch: str | None) -> tuple[RouterInterface | None, list[str]]:
        ri = self.router_interface(vlan)
        if ri is None:
            return None, [f"the router has no VLAN {vlan} interface"]
        if not ri.carried:
            return ri, [f"the router's VLAN {vlan} attachment on {ri.switch} is {ri.port.describe()}, which does not carry tagged VLAN {vlan}"]
        if not self.l2_connected(vlan, switch, ri.switch):
            return ri, [f"no VLAN {vlan} layer-2 path from {switch} to the router attachment on {ri.switch}"]
        return ri, []

    def _router_to_observer(self, observer: Observer) -> list[str]:
        """The router's return route must leave on the observer's VLAN interface."""
        back, ambiguous = self.route(observer.ip)
        if back is None:
            return [f"the router has no route back to observer {observer.ip}"]
        if back.vlan != observer.vlan:
            return [f"the router routes observer {observer.ip} via its VLAN {back.vlan} interface instead of VLAN {observer.vlan}"]
        reasons = [f"ambiguous equal-prefix routes to {observer.ip}"] if ambiguous else []
        return reasons

    def observer_to_router(self, observer: Observer) -> tuple[RouterInterface | None, list[str]]:
        ri, reasons = self._segment_reaches_router(observer.vlan, observer.switch)
        gateway = self.router_addresses.get(str(observer.gateway))
        if gateway is None:
            reasons.append(f"observer gateway {observer.gateway} is not a router address")
        elif gateway.vlan != observer.vlan:
            reasons.append(f"observer gateway {observer.gateway} belongs to the router's VLAN {gateway.vlan} interface")
        reasons.extend(self._router_to_observer(observer))
        return ri, reasons

    def _host_reply(self, attachment: HostAttachment, observer: Observer) -> list[str]:
        """How the target host sends its SYN-ACK back toward the observer."""
        if attachment.interface is None or attachment.vlan is None:
            return list(attachment.problems)
        if observer.ip in attachment.interface.network:
            if attachment.vlan == observer.vlan and self.l2_connected(observer.vlan, attachment.switch, observer.switch):
                return []
            return [f"{attachment.host} treats {observer.ip} as on-link (prefix /{attachment.interface.network.prefixlen}) "
                    f"but they share no VLAN {attachment.vlan} segment"]
        if attachment.gateway is None:
            return [f"{attachment.host} has no default gateway for off-link replies"]
        gateway = self.router_addresses.get(str(attachment.gateway))
        if gateway is None:
            return [f"{attachment.host} gateway {attachment.gateway} is not a router address; the reply is lost"]
        if gateway.vlan != attachment.vlan:
            return [f"{attachment.host} gateway {attachment.gateway} is the router's VLAN {gateway.vlan} address "
                    f"but the host sits in VLAN {attachment.vlan}"]
        _, reasons = self._segment_reaches_router(attachment.vlan, attachment.switch)
        return reasons

    def router_to_host(self, target_ip: IPv4Address, observer: Observer) -> tuple[RouterInterface | None, str | None, list[str]]:
        host = self.host_by_ip(target_ip)
        if host is None:
            return None, None, [f"no configured host holds {target_ip}"]
        out, ambiguous = self.route(target_ip)
        if out is None:
            return None, host, [f"the router has no route to {target_ip}"]
        reasons = [f"ambiguous equal-prefix routes to {target_ip}"] if ambiguous else []
        attachment = self.host_attachment(host)
        if attachment.vlan is None:
            reasons.extend(attachment.problems)
            return out, host, reasons
        if attachment.vlan != out.vlan:
            reasons.append(f"{host} is attached to VLAN {attachment.vlan} on {attachment.switch} but the router "
                           f"reaches {target_ip} through its VLAN {out.vlan} interface")
            return out, host, reasons
        _, segment = self._segment_reaches_router(out.vlan, attachment.switch)
        reasons.extend(segment)
        reasons.extend(self._host_reply(attachment, observer))
        return out, host, reasons

    def cross_vlan(self, observer: Observer, target_ip: str | IPv4Address, port: int,
                   protocol: str = "tcp") -> PathPrediction:
        """Predict a NEW connection from the observer through the router to a target."""
        target = IPv4Address(target_ip)
        entry, reasons = self.observer_to_router(observer)
        exit_interface, _, more = self.router_to_host(target, observer)
        reasons.extend(more)
        prediction = PathPrediction(False, None, entry.vlan if entry else None,
                                    exit_interface.vlan if exit_interface else None, reasons)
        if entry is not None and exit_interface is not None:
            prediction.action = decide(self.bundle.policy, source_ip=str(observer.ip), destination_ip=str(target),
                                       in_vlan=entry.vlan, out_vlan=exit_interface.vlan, port=port,
                                       protocol=protocol, hosts=self.host_addresses)
            if prediction.action == "deny":
                reasons.append(f"the router policy denies VLAN {entry.vlan} to VLAN {exit_interface.vlan} {protocol}/{port}")
        prediction.reachable = not reasons
        return prediction

    def local_control(self, observer: Observer, target_ip: str | IPv4Address) -> PathPrediction:
        """Predict the same-VLAN inventory connection that establishes service health."""
        target = IPv4Address(target_ip)
        reasons = []
        host = self.host_by_ip(target)
        if host is None:
            return PathPrediction(False, None, observer.vlan, observer.vlan, [f"no configured host holds {target}"])
        if target not in observer.interface.network:
            reasons.append(f"{target} is not on-link for observer {observer.interface}")
        attachment = self.host_attachment(host)
        if attachment.vlan is None:
            reasons.extend(attachment.problems)
        elif attachment.vlan != observer.vlan or not self.l2_connected(observer.vlan, observer.switch, attachment.switch):
            reasons.append(f"{host} is attached to VLAN {attachment.vlan} on {attachment.switch}, outside the "
                           f"observer's VLAN {observer.vlan} segment on {observer.switch}")
        else:
            reasons.extend(self._host_reply(attachment, observer))
            if attachment.interface is not None and observer.ip not in attachment.interface.network:
                reasons.extend(self._router_to_observer(observer))
        return PathPrediction(not reasons, "allow" if not reasons else None, observer.vlan, observer.vlan, reasons)

    def target_consistent(self, name: str, ip: str) -> str | None:
        """Why the lab could not start the planned service on this host, if anything."""
        if name not in self.host_nodes:
            return f"planned target {name} is absent from the configuration"
        if self.host_addresses.get(name) != ip:
            return f"planned target {name} no longer holds {ip}"
        return None
