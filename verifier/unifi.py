"""Import a UniFi Network export into a Netfish configuration bundle.

The input is a directory of saved UniFi Network API responses. Each file may be
the raw API envelope ``{"meta": ..., "data": [...]}`` or a bare JSON list:

    networkconf.json      /api/s/<site>/rest/networkconf        networks and VLANs
    device.json           /api/s/<site>/stat/device             gateway, switches, access points
    portconf.json         /api/s/<site>/rest/portconf           switch port profiles
    sta.json              /api/s/<site>/stat/sta                active clients
    user.json             /api/s/<site>/rest/user               known clients (names, fixed IPs)
    firewallrule.json     /api/s/<site>/rest/firewallrule       classic firewall rules
    firewallgroup.json    /api/s/<site>/rest/firewallgroup      address and port groups
    firewall_zone.json    /v2/api/site/<site>/firewall/zone     zone-based firewall zones
    firewall_policy.json  /v2/api/site/<site>/firewall-policies zone-based firewall policies

The importer writes ``network.json``, ``links.json``, ``policies.json``, and an
``import_report.json`` that records every mapped object, every construct it
skipped and why, the modeling assumptions, and a decision matrix of expected
actions for manual validation against the controller. Unsupported constructs
that could change the modeled policy stop the import unless ``--allow-partial``
is given; nothing is silently turned into a permissive expectation.

    python3 -m verifier import-unifi EXPORT_DIR --deployment deployment.json -o OUT_DIR

The export does not describe probe placement or services, so a deployment
manifest declares the TCP services to check and optionally which clients to
include and how to name them. The field mapping follows the UniFi Network API
data model; validate representative decisions against your controller before
relying on labels derived from an import.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
import json
from pathlib import Path
import re
import sys
from typing import Any

from permutation_engine import ConfigBundle, ConfigValidationError, validate_bundle

from .policy import decide

FORMAT_VERSION = 1
FILES = ("networkconf", "device", "portconf", "sta", "user", "firewallrule", "firewallgroup",
         "firewall_zone", "firewall_policy")
GATEWAY_TYPES = frozenset({"ugw", "udm", "uxg", "ucg", "udr", "udw"})
SWITCH_TYPES = frozenset({"usw"})
AP_TYPES = frozenset({"uap"})
MODELED_PURPOSES = {"corporate": "lan", "guest": "guest"}
INGRESS_RULESETS = {"LAN_IN": "lan", "GUEST_IN": "guest"}
EGRESS_RULESETS = frozenset({"LAN_OUT", "GUEST_OUT"})
PREDEFINED_INDEX = 3000
MAX_EXPANDED_PORTS = 1024
MAX_DECISIONS = 5000
NAME_PATTERN = re.compile(r"[^A-Za-z0-9_-]+")
ASSUMPTIONS = (
    "The default (untagged) network is modeled as VLAN 1; every network becomes a tagged router "
    "subinterface, including natives that are untagged on the wire.",
    "Gateway LAN ports are modeled as an internal switch connected to the router by a trunk "
    "carrying every modeled VLAN.",
    "UniFi 'All' and customized port profiles become trunks whose allowed list includes the native "
    "network's VLAN; native-only profiles become access ports; unprofiled ports behave like 'All'.",
    "Wired clients attach to their switch port as access ports in their network's VLAN even when the "
    "port profile is a trunk; wireless clients attach to their access point, modeled as a switch.",
    "Established/related traffic is accepted before any rule, so only NEW-connection rules matter.",
    "Classic rulesets: LAN_IN governs corporate networks and GUEST_IN governs guest networks, each "
    "with an implicit final accept; guest networks and networks with isolation enabled receive deny "
    "rules toward every other modeled VLAN at the predefined-rule position (index 3000).",
    "Zone-based firewall: policies apply in index order including predefined ones, and traffic that "
    "matches no policy is blocked.",
    "Only inter-VLAN forwarding is modeled: WAN, gateway-local, IPv6, VPN, traffic-management, and "
    "application rules are outside this scope.",
)


class ImportError_(ValueError):
    """The export cannot be mapped without guessing."""


@dataclass
class ImportReport:
    source_directory: str
    files: dict[str, int] = field(default_factory=dict)
    firewall_model: str = "none"
    networks: list[dict[str, Any]] = field(default_factory=list)
    skipped_networks: list[dict[str, Any]] = field(default_factory=list)
    devices: list[dict[str, Any]] = field(default_factory=list)
    skipped_devices: list[dict[str, Any]] = field(default_factory=list)
    hosts: list[dict[str, Any]] = field(default_factory=list)
    skipped_clients: list[dict[str, Any]] = field(default_factory=list)
    rules: list[dict[str, Any]] = field(default_factory=list)
    skipped_rules: list[dict[str, Any]] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=lambda: list(ASSUMPTIONS))
    decisions: list[dict[str, Any]] = field(default_factory=list)
    bundle_written: bool = False
    baseline_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"format_version": FORMAT_VERSION, **asdict(self)}


# Loading ---------------------------------------------------------------------

def _rows(value: Any, label: str) -> list[dict[str, Any]]:
    if isinstance(value, dict) and isinstance(value.get("data"), list):
        value = value["data"]
    if not isinstance(value, list):
        raise ImportError_(f"{label} must be a JSON list or an API envelope with a data list")
    return [row for row in value if isinstance(row, dict)]


def load_export(directory: str | Path) -> tuple[dict[str, list[dict[str, Any]]], dict[str, int]]:
    """Read every recognized file; missing optional files are empty lists."""
    directory = Path(directory)
    if not directory.is_dir():
        raise ImportError_(f"{directory} is not a directory")
    export, counts = {}, {}
    for name in FILES:
        path = directory / f"{name}.json"
        if path.is_file():
            export[name] = _rows(json.loads(path.read_text(encoding="utf-8-sig")), path.name)
            counts[name] = len(export[name])
        else:
            export[name] = []
    for required in ("networkconf", "device"):
        if required not in counts:
            raise ImportError_(f"{directory / (required + '.json')} is required")
    return export, counts


def _int(value: Any) -> int | None:
    if type(value) is int:
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value)
    return None


def _mac(value: Any) -> str | None:
    return value.lower() if isinstance(value, str) and value else None


# Mapping ---------------------------------------------------------------------

@dataclass
class Network:
    id: str
    name: str
    vlan: int
    gateway: IPv4Interface
    kind: str
    isolated: bool
    zone_id: str | None = None

    @property
    def subnet(self) -> IPv4Network:
        return self.gateway.network


@dataclass
class Device:
    id: str
    mac: str
    name: str
    node: str
    kind: str
    raw: dict[str, Any]


@dataclass
class Host:
    node: str
    mac: str
    label: str
    interface: IPv4Interface
    network: Network
    switch: str
    port: int
    services: list[dict[str, Any]]


@dataclass
class Rule:
    """One ordered policy rule before expansion into Netfish host/VLAN rules."""
    order: tuple
    origin: str
    action: str
    protocol: str
    ports: list[int] | None
    source: tuple[str, Any]
    destination: tuple[str, Any]


class UnifiImporter:
    def __init__(self, export: dict[str, list[dict[str, Any]]], deployment: dict[str, Any] | None = None):
        self.export = export
        self.deployment = deployment or {}
        self.report = ImportReport("")
        self.networks: dict[str, Network] = {}
        self.by_vlan: dict[int, Network] = {}
        self.devices: dict[str, Device] = {}
        self.hosts: list[Host] = []
        self.names: set[str] = set()
        self.nodes: list[dict[str, Any]] = []
        self.links: list[dict[str, Any]] = []
        self.profiles = {row["_id"]: row for row in export["portconf"] if isinstance(row.get("_id"), str)}
        self.groups = {row["_id"]: row for row in export["firewallgroup"] if isinstance(row.get("_id"), str)}
        self.gateway: Device | None = None
        self.gateway_switch: str | None = None

    # Names -------------------------------------------------------------------

    # Linux interface names hold 15 characters: "<node>-eth0.4094" for the router,
    # "<node>-eth<port>" with up to three port digits for switches, "<node>-eth0" for hosts.
    NAME_LIMITS = {"router": 5, "switch": 8, "host": 10}

    def _name(self, preferred: str, fallback: str, role: str = "host") -> str:
        limit = self.NAME_LIMITS[role]
        overrides = self.deployment.get("names", {})
        candidate = overrides.get(preferred) or preferred
        if candidate in overrides.values() and len(candidate) > limit:
            self.report.warnings.append(f"name override {candidate!r} exceeds {limit} characters for a {role}; truncated")
        candidate = NAME_PATTERN.sub("", candidate.replace(" ", "-"))[:limit].strip("-_") or fallback
        if not candidate[0].isalpha():
            candidate = ("n" + candidate)[:limit]
        if candidate.lower().startswith(("scan", "observer")):
            candidate = ("u" + candidate)[:limit]
        base, suffix = candidate, 2
        while candidate in self.names:
            tail = str(suffix)
            candidate, suffix = base[:limit - len(tail)] + tail, suffix + 1
        self.names.add(candidate)
        return candidate

    # Networks ----------------------------------------------------------------

    def map_networks(self) -> None:
        zone_of = {}
        for zone in self.export["firewall_zone"]:
            for network_id in zone.get("network_ids", []) or []:
                zone_of[network_id] = zone.get("_id")
        for row in self.export["networkconf"]:
            name, network_id = row.get("name", "?"), row.get("_id")
            purpose = row.get("purpose")
            if not isinstance(network_id, str):
                self.report.skipped_networks.append({"name": name, "reason": "missing _id"})
                continue
            if row.get("enabled") is False:
                self.report.skipped_networks.append({"name": name, "reason": "disabled"})
                continue
            if purpose not in MODELED_PURPOSES:
                self.report.skipped_networks.append({"name": name, "reason": f"purpose {purpose!r} is outside the LAN scope"})
                continue
            try:
                gateway = IPv4Interface(row.get("ip_subnet"))
            except (TypeError, ValueError):
                self.report.skipped_networks.append({"name": name, "reason": "no IPv4 ip_subnet"})
                continue
            if gateway.network.prefixlen > 30:
                self.report.skipped_networks.append({"name": name, "reason": "subnet smaller than /30"})
                continue
            if row.get("vlan_enabled") is True or (row.get("vlan_enabled") is None and _int(row.get("vlan")) not in (None, 0, 1)):
                vlan = _int(row.get("vlan"))
                if vlan is None or not 1 <= vlan <= 4094:
                    self.report.unsupported.append(f"network {name!r} enables VLAN tagging without a valid VLAN id")
                    continue
            else:
                vlan = 1
            if vlan in self.by_vlan:
                self.report.unsupported.append(f"networks {self.by_vlan[vlan].name!r} and {name!r} both map to VLAN {vlan}")
                continue
            for other in self.networks.values():
                if other.subnet.overlaps(gateway.network):
                    self.report.unsupported.append(f"networks {other.name!r} and {name!r} have overlapping subnets")
                    break
            else:
                network = Network(network_id, name, vlan, gateway, MODELED_PURPOSES[purpose],
                                  bool(row.get("network_isolation_enabled")), zone_of.get(network_id))
                self.networks[network_id] = network
                self.by_vlan[vlan] = network
                self.report.networks.append({"unifi_id": network_id, "name": name, "vlan": vlan,
                                             "gateway": str(gateway), "kind": network.kind,
                                             "isolated": network.isolated, "zone_id": network.zone_id})
        if len(self.networks) < 2:
            raise ImportError_("at least two routed LAN networks with IPv4 subnets are required")

    # Devices and topology ----------------------------------------------------

    def map_devices(self) -> None:
        gateways = []
        for row in self.export["device"]:
            mac, kind = _mac(row.get("mac")), row.get("type")
            if mac is None or kind not in GATEWAY_TYPES | SWITCH_TYPES | AP_TYPES:
                self.report.skipped_devices.append({"name": row.get("name"), "mac": mac,
                                                    "reason": f"unsupported device type {kind!r}"})
                continue
            label = row.get("name") or row.get("hostname") or mac.replace(":", "")[-6:]
            prefix = {"gateway": "gw", "switch": "sw", "ap": "ap"}
            role = "gateway" if kind in GATEWAY_TYPES else "switch" if kind in SWITCH_TYPES else "ap"
            device = Device(row.get("_id") or mac, mac, label,
                            self._name(label, f"{prefix[role]}{len(self.devices) + 1}", "router" if role == "gateway" else "switch"),
                            role, row)
            self.devices[mac] = device
            if role == "gateway":
                gateways.append(device)
        if len(gateways) != 1:
            raise ImportError_(f"exactly one gateway device is required; found {len(gateways)}")
        self.gateway = gateways[0]
        self.gateway_switch = self._name(self.gateway.node + "-sw", "gwsw", "switch")
        for device in self.devices.values():
            self.report.devices.append({"unifi_name": device.name, "mac": device.mac, "type": device.raw.get("type"),
                                        "node": device.node, "role": device.kind})

    def _profile(self, device: Device, port_idx: int) -> dict[str, Any] | None:
        """The effective port profile: override first, then the port table."""
        for override in device.raw.get("port_overrides", []) or []:
            if _int(override.get("port_idx")) == port_idx and isinstance(override.get("portconf_id"), str):
                return self.profiles.get(override["portconf_id"], {"_id": override["portconf_id"], "missing": True})
        for port in device.raw.get("port_table", []) or []:
            if _int(port.get("port_idx")) == port_idx and isinstance(port.get("portconf_id"), str):
                return self.profiles.get(port["portconf_id"], {"_id": port["portconf_id"], "missing": True})
        return None

    def _switch_port(self, device: Device, port_idx: int, where: str) -> dict[str, Any] | None:
        """Translate a port profile into a Netfish switch_port; None means disabled."""
        every = sorted(self.by_vlan)
        profile = self._profile(device, port_idx)
        if profile is None:
            return {"mode": "trunk", "allowed_vlans": every}
        if profile.get("missing"):
            self.report.warnings.append(f"{where}: port profile {profile['_id']} is not in portconf.json; treated as 'All'")
            return {"mode": "trunk", "allowed_vlans": every}
        forward = profile.get("forward", "all")
        native = self.networks.get(profile.get("native_networkconf_id"))
        if forward == "disabled":
            return None
        if forward == "native":
            if native is None:
                self.report.warnings.append(f"{where}: native-only profile {profile.get('name')!r} has no modeled native network")
                return None
            return {"mode": "access", "vlan": native.vlan}
        if forward == "customize":
            management = profile.get("tagged_vlan_mgmt")
            if management == "block_all":
                if native is None:
                    return None
                return {"mode": "access", "vlan": native.vlan}
            if management == "custom":
                excluded = set(profile.get("excluded_networkconf_ids", []) or [])
                allowed = {n.vlan for i, n in self.networks.items() if i not in excluded}
            elif management == "auto" or management is None and "tagged_networkconf_ids" not in profile:
                allowed = set(every)
            else:
                allowed = {self.networks[i].vlan for i in profile.get("tagged_networkconf_ids", []) or [] if i in self.networks}
            if native is not None:
                allowed.add(native.vlan)
            if not allowed:
                self.report.warnings.append(f"{where}: customized profile {profile.get('name')!r} carries no modeled VLAN")
                return None
            return {"mode": "trunk", "allowed_vlans": sorted(allowed)}
        return {"mode": "trunk", "allowed_vlans": every}

    def build_topology(self) -> None:
        assert self.gateway is not None and self.gateway_switch is not None
        every = sorted(self.by_vlan)
        self.nodes.append({"name": self.gateway.node, "type": "router"})
        self.nodes.append({"name": self.gateway_switch, "type": "switch"})
        self.links.append({"node1": self.gateway.node, "node2": self.gateway_switch,
                           "node1_port": 0, "node1_interface": f"{self.gateway.node}-eth0",
                           "node2_port": 0, "node2_interface": f"{self.gateway_switch}-eth0",
                           "node2_switch_port": {"mode": "trunk", "allowed_vlans": every},
                           "node1_vlan_interfaces": [{"vlan": n.vlan, "ip": str(n.gateway)}
                                                     for n in sorted(self.networks.values(), key=lambda n: n.vlan)]})
        self.connected = {self.gateway.mac}
        pending = [d for d in self.devices.values() if d.kind != "gateway"]
        progress = True
        while pending and progress:
            progress, remaining = False, []
            for device in pending:
                uplink = device.raw.get("uplink") or {}
                upstream = _mac(uplink.get("uplink_mac"))
                remote_port = _int(uplink.get("uplink_remote_port"))
                local_port = _int(uplink.get("port_idx"))
                if upstream is None or remote_port is None:
                    port = self._lldp_uplink(device)
                    if port is not None:
                        upstream, remote_port, local_port = port
                if upstream not in self.connected:
                    remaining.append(device)
                    continue
                parent = self.devices[upstream]
                parent_node = self.gateway_switch if parent.kind == "gateway" else parent.node
                parent_port = self._switch_port(parent, remote_port, f"{parent.name} port {remote_port}")
                if parent_port is None:
                    self.report.skipped_devices.append({"name": device.name, "mac": device.mac,
                                                        "reason": f"uplink port {remote_port} on {parent.name} is disabled"})
                    self.connected.add(device.mac)
                    device.kind = "skipped"
                    progress = True
                    continue
                if local_port is None:
                    local_port = 0
                own_port = self._switch_port(device, local_port, f"{device.name} uplink port {local_port}") \
                    if device.kind == "switch" else {"mode": "trunk", "allowed_vlans": every}
                if own_port is None:
                    own_port = {"mode": "trunk", "allowed_vlans": every}
                self.nodes.append({"name": device.node, "type": "switch"})
                self.links.append({"node1": device.node, "node2": parent_node,
                                   "node1_port": local_port, "node1_interface": f"{device.node}-eth{local_port}",
                                   "node2_port": remote_port, "node2_interface": f"{parent_node}-eth{remote_port}",
                                   "node1_switch_port": own_port, "node2_switch_port": parent_port})
                self.connected.add(device.mac)
                progress = True
            pending = remaining
        for device in pending:
            self.report.skipped_devices.append({"name": device.name, "mac": device.mac,
                                                "reason": "no uplink to a modeled device"})
            device.kind = "skipped"

    def _lldp_uplink(self, device: Device) -> tuple[str, int, int] | None:
        known = {d.mac for d in self.devices.values()}
        for port in device.raw.get("port_table", []) or []:
            for neighbor in port.get("lldp_table", []) or []:
                chassis = _mac(neighbor.get("chassis_id"))
                remote = _int(neighbor.get("port_id"))
                if chassis in known and remote is not None:
                    return chassis, remote, _int(port.get("port_idx")) or 0
        for neighbor in device.raw.get("lldp_table", []) or []:
            chassis = _mac(neighbor.get("chassis_id"))
            remote = _int(neighbor.get("port_id"))
            if chassis in known and remote is not None:
                return chassis, remote, _int(neighbor.get("local_port_idx")) or 0
        return None

    # Clients -----------------------------------------------------------------

    def _selected(self, candidates: set[str]) -> bool:
        selection = self.deployment.get("clients")
        if selection in (None, "all"):
            return True
        return bool(candidates & {str(item).lower() for item in selection})

    def _services_for(self, candidates: set[str]) -> list[dict[str, Any]]:
        declared = self.deployment.get("services", {})
        services = []
        for key, entries in declared.items():
            if str(key).lower() in candidates:
                for entry in entries:
                    protocol, port = entry.get("protocol", "tcp"), _int(entry.get("port"))
                    if protocol not in ("tcp", "udp") or port is None or not 1 <= port <= 65535:
                        raise ImportError_(f"deployment service for {key!r} needs protocol tcp/udp and a port 1..65535")
                    services.append({"name": entry.get("name") or f"{protocol}-{port}", "protocol": protocol, "port": port})
        return services

    def map_clients(self) -> None:
        known = {}
        for row in self.export["user"]:
            mac = _mac(row.get("mac"))
            if mac:
                known[mac] = row
        seen = set()
        device_macs = set(self.devices)
        ap_ports: dict[str, int] = {}
        used_addresses = {n.gateway.ip for n in self.networks.values()}
        used_ports: set[tuple[str, int]] = {(link["node2"], link["node2_port"]) for link in self.links} | \
            {(link["node1"], link["node1_port"]) for link in self.links}
        rows = list(self.export["sta"]) + [row for mac, row in known.items()
                                           if mac not in {_mac(r.get("mac")) for r in self.export["sta"]}]
        for row in rows:
            mac = _mac(row.get("mac"))
            if mac is None or mac in seen:
                continue
            seen.add(mac)
            if mac in device_macs:
                continue
            user = known.get(mac, {})
            label = row.get("name") or user.get("name") or row.get("hostname") or user.get("hostname") or mac
            candidates = {mac, str(label).lower()}
            address = row.get("ip") or (user.get("fixed_ip") if user.get("use_fixedip") else None)
            if address:
                candidates.add(str(address).lower())
            if not self._selected(candidates):
                continue
            try:
                ip = IPv4Address(address)
            except (TypeError, ValueError):
                self.report.skipped_clients.append({"label": label, "mac": mac, "reason": "no IPv4 address"})
                continue
            network = self.networks.get(row.get("network_id") or user.get("network_id"))
            if network is None:
                network = next((n for n in self.networks.values() if ip in n.subnet), None)
            if network is None:
                self.report.skipped_clients.append({"label": label, "mac": mac, "reason": f"{ip} is in no modeled network"})
                continue
            if ip not in network.subnet:
                self.report.skipped_clients.append({"label": label, "mac": mac,
                                                    "reason": f"{ip} is outside its network {network.name!r} ({network.subnet})"})
                continue
            if ip in used_addresses:
                self.report.skipped_clients.append({"label": label, "mac": mac, "reason": f"{ip} is already assigned"})
                continue
            switch_mac = _mac(row.get("sw_mac")) if row.get("is_wired", True) else None
            ap_mac = _mac(row.get("ap_mac"))
            attach = self.devices.get(switch_mac) or self.devices.get(ap_mac) or self.devices.get(_mac(user.get("last_uplink_mac")))
            if attach is None or attach.kind == "skipped" or attach.mac not in self.connected:
                self.report.skipped_clients.append({"label": label, "mac": mac, "reason": "no modeled switch or access point attachment"})
                continue
            if attach.kind == "ap":
                port = ap_ports[attach.mac] = ap_ports.get(attach.mac, 100) + 1
                node = attach.node
            else:
                port = _int(row.get("sw_port"))
                node = self.gateway_switch if attach.kind == "gateway" else attach.node
                if port is None:
                    self.report.skipped_clients.append({"label": label, "mac": mac, "reason": "wired client without a switch port"})
                    continue
                if (node, port) in used_ports:
                    self.report.skipped_clients.append({"label": label, "mac": mac,
                                                        "reason": f"port {port} on {attach.name} is an uplink or already used; "
                                                                  "an unmanaged switch behind it is not modeled"})
                    continue
                mode = self._switch_port(attach, port, f"{attach.name} port {port}")
                if mode is None:
                    self.report.skipped_clients.append({"label": label, "mac": mac, "reason": f"port {port} on {attach.name} is disabled"})
                    continue
                if mode["mode"] == "access" and mode["vlan"] != network.vlan:
                    self.report.warnings.append(f"client {label!r} reports network {network.name!r} (VLAN {network.vlan}) but its "
                                                f"port is access VLAN {mode['vlan']}; the client's network is used")
            used_ports.add((node, port))
            used_addresses.add(ip)
            host_node = self._name(str(label), f"h{len(self.hosts) + 1}")
            host = Host(host_node, mac, str(label), IPv4Interface(f"{ip}/{network.subnet.prefixlen}"), network, node, port,
                        self._services_for(candidates | {host_node.lower()}))
            self.hosts.append(host)
            self.nodes.append({"name": host.node, "type": "host", "ip": str(host.interface),
                               "default_route": f"via {network.gateway.ip}", "role": f"UniFi client {label}",
                               "mac": mac, "services": host.services})
            self.links.append({"node1": host.node, "node2": node, "node1_port": 0, "node1_interface": f"{host.node}-eth0",
                               "node2_port": port, "node2_interface": f"{node}-eth{port}",
                               "node2_switch_port": {"mode": "access", "vlan": network.vlan}})
            self.report.hosts.append({"node": host.node, "unifi_name": label, "mac": mac, "ip": str(host.interface),
                                      "vlan": network.vlan, "attached_to": node, "port": port,
                                      "services": host.services})
        if not self.hosts:
            raise ImportError_("no client could be modeled; check sta.json/user.json and the deployment selection")

    # Policy ------------------------------------------------------------------

    def _ports(self, text: Any, origin: str) -> list[int] | None | str:
        """Parse '80', '80,443', '1000-1010'; return a reason string when unsupported."""
        if text in (None, "", "any"):
            return None
        ports: set[int] = set()
        for part in str(text).split(","):
            part = part.strip()
            if "-" in part:
                low, high = (_int(p) for p in part.split("-", 1))
                if low is None or high is None or not 1 <= low <= high <= 65535:
                    return f"{origin}: invalid port range {part!r}"
                if high - low + 1 > MAX_EXPANDED_PORTS:
                    return f"{origin}: port range {part} spans more than {MAX_EXPANDED_PORTS} ports"
                ports.update(range(low, high + 1))
            else:
                port = _int(part)
                if port is None or not 1 <= port <= 65535:
                    return f"{origin}: invalid port {part!r}"
                ports.add(port)
        if len(ports) > MAX_EXPANDED_PORTS:
            return f"{origin}: more than {MAX_EXPANDED_PORTS} ports"
        return sorted(ports)

    def _endpoint_from_address(self, text: str, origin: str) -> tuple[str, Any] | str:
        """Resolve an IPv4 literal/CIDR to ('host', Host) or ('vlan', Network)."""
        try:
            network = IPv4Network(text, strict=False)
        except ValueError:
            return f"{origin}: unsupported address {text!r}"
        if network.prefixlen == 32:
            host = next((h for h in self.hosts if h.interface.ip == network.network_address), None)
            if host is None:
                return f"{origin}: address {text} is not a modeled client"
            return ("host", host)
        match = next((n for n in self.networks.values() if n.subnet == network), None)
        if match is None:
            return f"{origin}: subnet {text} is not exactly one modeled network"
        return ("vlan", match)

    def _endpoints_from_group(self, group_id: str, origin: str) -> list[tuple[str, Any]] | str:
        group = self.groups.get(group_id)
        if group is None:
            return f"{origin}: firewall group {group_id} is not in firewallgroup.json"
        if group.get("group_type") != "address-group":
            return f"{origin}: group {group.get('name')!r} is not an IPv4 address group"
        endpoints = []
        for member in group.get("group_members", []) or []:
            endpoint = self._endpoint_from_address(str(member), f"{origin} group {group.get('name')!r}")
            if isinstance(endpoint, str):
                return endpoint
            endpoints.append(endpoint)
        return endpoints or f"{origin}: group {group.get('name')!r} is empty"

    def _classic_rules(self) -> list[Rule]:
        rules: list[Rule] = []
        for row in sorted(self.export["firewallrule"], key=lambda r: (_int(r.get("rule_index")) or 0)):
            origin = f"firewallrule {row.get('ruleset')} #{row.get('rule_index')} {row.get('name')!r}"
            ruleset = row.get("ruleset")
            if row.get("enabled") is False:
                self.report.skipped_rules.append({"origin": origin, "severity": "out_of_scope", "reason": "disabled"})
                continue
            if ruleset in EGRESS_RULESETS:
                self.report.unsupported.append(f"{origin}: egress rulesets cannot be merged into one first-match list")
                continue
            if ruleset not in INGRESS_RULESETS:
                self.report.skipped_rules.append({"origin": origin, "severity": "out_of_scope",
                                                  "reason": f"ruleset {ruleset} is outside inter-VLAN forwarding"})
                continue
            if any(row.get(k) for k in ("state_established", "state_related", "state_invalid")) and not row.get("state_new"):
                self.report.skipped_rules.append({"origin": origin, "severity": "out_of_scope",
                                                  "reason": "matches only non-NEW connection states"})
                continue
            problem = None
            if row.get("src_port"):
                problem = "source port matching is not modeled"
            elif row.get("src_mac_address"):
                problem = "MAC matching is not modeled"
            elif row.get("ipsec") not in (None, ""):
                problem = "IPsec matching is not modeled"
            elif row.get("protocol_match_excepted"):
                problem = "negated protocol matching is not modeled"
            if problem:
                self.report.unsupported.append(f"{origin}: {problem}")
                continue
            action = {"accept": "allow", "drop": "deny", "reject": "deny"}.get(row.get("action"))
            if action is None:
                self.report.unsupported.append(f"{origin}: unknown action {row.get('action')!r}")
                continue
            protocols = {"all": ["any"], "tcp": ["tcp"], "udp": ["udp"], "tcp_udp": ["tcp", "udp"], "icmp": ["icmp"]}.get(
                row.get("protocol", "all"))
            if protocols is None:
                self.report.unsupported.append(f"{origin}: protocol {row.get('protocol')!r} is not modeled")
                continue
            if row.get("protocol") == "icmp" and row.get("icmp_typename") not in (None, "", "any"):
                self.report.warnings.append(f"{origin}: ICMP type {row.get('icmp_typename')!r} is not modeled; the rule matches all ICMP")
            ports = self._ports(row.get("dst_port"), origin)
            if isinstance(ports, str):
                self.report.unsupported.append(ports)
                continue
            groups = self._split_groups(row, origin)
            if isinstance(groups, str):
                self.report.unsupported.append(groups)
                continue
            source_groups, destination_groups, port_groups = groups
            if port_groups:
                if ports is not None:
                    self.report.unsupported.append(f"{origin}: both dst_port and a port group are set")
                    continue
                members = [str(m) for gid in port_groups for m in self.groups[gid].get("group_members", []) or []]
                ports = self._ports(",".join(members), origin)
                if isinstance(ports, str):
                    self.report.unsupported.append(ports)
                    continue
            if ports is not None and protocols[0] in ("any", "icmp"):
                self.report.unsupported.append(f"{origin}: destination ports require a TCP/UDP protocol")
                continue
            sources = self._classic_endpoints(row, "src", origin, INGRESS_RULESETS[ruleset], source_groups)
            destinations = self._classic_endpoints(row, "dst", origin, None, destination_groups)
            if isinstance(sources, str) or isinstance(destinations, str):
                reason = sources if isinstance(sources, str) else destinations
                if reason.endswith("(out of scope)"):
                    self.report.skipped_rules.append({"origin": origin, "severity": "out_of_scope", "reason": reason})
                else:
                    self.report.unsupported.append(reason)
                continue
            index = _int(row.get("rule_index")) or 0
            for protocol in protocols:
                for source in sources:
                    for destination in destinations:
                        rules.append(Rule((index, len(rules)), origin, action, protocol, ports, source, destination))
        return rules

    def _split_groups(self, row, origin):
        """Classic rules reference address groups and port groups through the same id lists."""
        result = {"src": [], "dst": [], "ports": []}
        for side in ("src", "dst"):
            for group_id in row.get(f"{side}_firewallgroup_ids") or []:
                group = self.groups.get(group_id)
                if group is None:
                    return f"{origin}: firewall group {group_id} is not in firewallgroup.json"
                kind = group.get("group_type")
                if kind == "port-group":
                    if side == "src":
                        return f"{origin}: source port groups are not modeled"
                    result["ports"].append(group_id)
                elif kind == "address-group":
                    result[side].append(group_id)
                else:
                    return f"{origin}: group {group.get('name')!r} of type {kind!r} is not modeled"
        return result["src"], result["dst"], result["ports"]

    def _classic_endpoints(self, row, side, origin, kind_filter, group_ids) -> list[tuple[str, Any]] | str:
        network_id = row.get(f"{side}_networkconf_id")
        network_type = row.get(f"{side}_networkconf_type")
        address = row.get(f"{side}_address")
        if group_ids:
            endpoints = []
            for group_id in group_ids:
                resolved = self._endpoints_from_group(group_id, origin)
                if isinstance(resolved, str):
                    return resolved
                endpoints.extend(resolved)
            return endpoints
        if network_type == "ADDRv4" and address:
            endpoint = self._endpoint_from_address(address, origin)
            return endpoint if isinstance(endpoint, str) else [endpoint]
        if network_id:
            network = self.networks.get(network_id)
            if network is None:
                return f"{origin}: {side} network {network_id} is not a modeled network"
            if kind_filter and network.kind != kind_filter:
                return f"{origin}: {side} network {network.name!r} is governed by another ruleset, so this rule never matches (out of scope)"
            return [("vlan", network)]
        candidates = [n for n in self.networks.values() if kind_filter is None or n.kind == kind_filter]
        return [("vlan", n) for n in sorted(candidates, key=lambda n: n.vlan)]

    def _zone_rules(self) -> list[Rule]:
        zones = {z["_id"]: z for z in self.export["firewall_zone"] if isinstance(z.get("_id"), str)}
        rules: list[Rule] = []
        for row in sorted(self.export["firewall_policy"], key=lambda r: (_int(r.get("index")) or 0)):
            origin = f"firewall_policy #{row.get('index')} {row.get('name')!r}"
            if row.get("enabled") is False:
                self.report.skipped_rules.append({"origin": origin, "severity": "out_of_scope", "reason": "disabled"})
                continue
            if row.get("ip_version", "BOTH") == "IPV6":
                self.report.skipped_rules.append({"origin": origin, "severity": "out_of_scope", "reason": "IPv6 only"})
                continue
            state_type = row.get("connection_state_type", "ALL")
            if state_type == "RESPOND_ONLY" or (state_type == "CUSTOM" and "NEW" not in (row.get("connection_states") or [])):
                self.report.skipped_rules.append({"origin": origin, "severity": "out_of_scope",
                                                  "reason": "matches only non-NEW connection states"})
                continue
            schedule = row.get("schedule") or {}
            if schedule.get("mode", "ALWAYS") != "ALWAYS":
                self.report.unsupported.append(f"{origin}: scheduled policies are not modeled")
                continue
            action = {"ALLOW": "allow", "BLOCK": "deny", "REJECT": "deny"}.get(str(row.get("action", "")).upper())
            if action is None:
                self.report.unsupported.append(f"{origin}: unknown action {row.get('action')!r}")
                continue
            protocols = {"all": ["any"], "tcp": ["tcp"], "udp": ["udp"], "tcp_udp": ["tcp", "udp"], "icmp": ["icmp"]}.get(
                str(row.get("protocol", "all")).lower())
            if protocols is None:
                self.report.unsupported.append(f"{origin}: protocol {row.get('protocol')!r} is not modeled")
                continue
            source, destination = row.get("source") or {}, row.get("destination") or {}
            if source.get("port_matching_type", "ANY") != "ANY":
                self.report.unsupported.append(f"{origin}: source port matching is not modeled")
                continue
            if any(side.get(k) for side in (source, destination) for k in ("match_opposite_networks", "match_opposite_ips", "match_opposite_ports")):
                self.report.unsupported.append(f"{origin}: negated (match opposite) matching is not modeled")
                continue
            ports = None
            port_type = destination.get("port_matching_type", "ANY")
            if port_type == "SPECIFIC":
                ports = self._ports(destination.get("port"), origin)
            elif port_type == "OBJECT":
                groups = destination.get("port_group_ids") or []
                members = []
                for group_id in groups:
                    group = self.groups.get(group_id)
                    if group is None or group.get("group_type") != "port-group":
                        ports = f"{origin}: port group {group_id} is not in firewallgroup.json"
                        break
                    members.extend(str(m) for m in group.get("group_members", []) or [])
                else:
                    ports = self._ports(",".join(members), origin)
            elif port_type != "ANY":
                ports = f"{origin}: port matching type {port_type!r} is not modeled"
            if isinstance(ports, str):
                self.report.unsupported.append(ports)
                continue
            if ports is not None and protocols[0] in ("any", "icmp"):
                self.report.unsupported.append(f"{origin}: destination ports require a TCP/UDP protocol")
                continue
            sources = self._zone_endpoints(source, zones, origin, "source")
            destinations = self._zone_endpoints(destination, zones, origin, "destination")
            if isinstance(sources, str) or isinstance(destinations, str):
                reason = sources if isinstance(sources, str) else destinations
                if reason.endswith("(out of scope)"):
                    self.report.skipped_rules.append({"origin": origin, "severity": "out_of_scope", "reason": reason})
                else:
                    self.report.unsupported.append(reason)
                continue
            index = _int(row.get("index")) or 0
            for protocol in protocols:
                for src in sources:
                    for dst in destinations:
                        rules.append(Rule((index, len(rules)), origin, action, protocol, ports, src, dst))
        return rules

    def _zone_endpoints(self, side, zones, origin, label) -> list[tuple[str, Any]] | str:
        zone = zones.get(side.get("zone_id"))
        if zone is None:
            return f"{origin}: {label} zone {side.get('zone_id')!r} is not in firewall_zone.json"
        members = [self.networks[i] for i in zone.get("network_ids", []) or [] if i in self.networks]
        if not members:
            return f"{origin}: {label} zone {zone.get('name')!r} has no modeled LAN network (out of scope)"
        target = str(side.get("matching_target", "ANY")).upper()
        if target == "ANY":
            return [("vlan", n) for n in sorted(members, key=lambda n: n.vlan)]
        if target == "NETWORK":
            selected = [n for n in members if n.id in (side.get("network_ids") or [])]
            if not selected:
                return f"{origin}: {label} networks are not modeled LAN networks"
            return [("vlan", n) for n in sorted(selected, key=lambda n: n.vlan)]
        if target == "IP":
            endpoints = []
            for text in side.get("ips") or []:
                endpoint = self._endpoint_from_address(str(text), origin)
                if isinstance(endpoint, str):
                    return endpoint
                endpoints.append(endpoint)
            return endpoints or f"{origin}: {label} IP list is empty"
        return f"{origin}: {label} matching target {target!r} is not modeled"

    def build_policy(self) -> dict[str, Any]:
        if self.export["firewall_policy"] or self.export["firewall_zone"]:
            self.report.firewall_model = "zone_based"
            if self.export["firewallrule"]:
                self.report.warnings.append("both classic firewallrule and zone-based firewall_policy files are present; "
                                            "the zone-based policies are used")
            rules, default = self._zone_rules(), "deny"
        elif self.export["firewallrule"]:
            self.report.firewall_model = "classic"
            rules, default = self._classic_rules(), "allow"
        else:
            self.report.firewall_model = "classic"
            self.report.warnings.append("no firewall rules were exported; only the implicit classic defaults are modeled")
            rules, default = [], "allow"
        if self.report.firewall_model == "classic":
            every = sorted(self.networks.values(), key=lambda n: n.vlan)
            for network in every:
                if network.kind == "guest" or network.isolated:
                    reason = "guest isolation" if network.kind == "guest" else "network isolation"
                    for other in every:
                        if other is not network:
                            rules.append(Rule((PREDEFINED_INDEX, len(rules)), f"predefined {reason} for {network.name!r}",
                                              "deny", "any", None, ("vlan", network), ("vlan", other)))
            rules.sort(key=lambda rule: rule.order)
        host_rules, vlan_rules = [], []
        host_by_node = {h.node: h for h in self.hosts}
        for rule in rules:
            (src_kind, src), (dst_kind, dst) = rule.source, rule.destination
            if src_kind == "vlan" and dst_kind == "vlan":
                if src is dst:
                    continue
                vlan_rules.append((rule, {"source_vlan": src.vlan, "destination_vlan": dst.vlan, "protocol": rule.protocol,
                                          **({"ports": rule.ports} if rule.ports else {}), "action": rule.action}))
            elif src_kind == "host" and dst_kind == "host":
                host_rules.append((rule, {"source": src.node, "destination": dst.node, "protocol": rule.protocol,
                                          **({"ports": rule.ports} if rule.ports else {}), "action": rule.action}))
            else:
                # Expand a host-to-network (or network-to-host) rule into host pairs for modeled hosts.
                hosts_src = [src] if src_kind == "host" else [h for h in self.hosts if h.network is src]
                hosts_dst = [dst] if dst_kind == "host" else [h for h in self.hosts if h.network is dst]
                if not hosts_src or not hosts_dst:
                    self.report.skipped_rules.append({"origin": rule.origin, "severity": "out_of_scope",
                                                      "reason": "host-scoped rule with no modeled peer hosts"})
                    continue
                for a in hosts_src:
                    for b in hosts_dst:
                        if a is not b and a.network is not b.network:
                            host_rules.append((rule, {"source": a.node, "destination": b.node, "protocol": rule.protocol,
                                                      **({"ports": rule.ports} if rule.ports else {}), "action": rule.action}))
        # Netfish evaluates host rules before VLAN rules; detect orderings that cannot be expressed.
        for host_rule, mapped in host_rules:
            src, dst = host_by_node[mapped["source"]], host_by_node[mapped["destination"]]
            for vlan_rule, vmapped in vlan_rules:
                if vlan_rule.order >= host_rule.order or vmapped["action"] == mapped["action"]:
                    continue
                if (vmapped["source_vlan"], vmapped["destination_vlan"]) != (src.network.vlan, dst.network.vlan):
                    continue
                if not _overlap(vmapped, mapped):
                    continue
                self.report.unsupported.append(
                    f"{host_rule.origin} is ordered after {vlan_rule.origin} with the opposite action for the same "
                    "traffic; Netfish evaluates host rules first, so this order cannot be expressed")
                break
        for rule, mapped in host_rules + vlan_rules:
            self.report.rules.append({"origin": rule.origin, **mapped})
        policy = {"inter_vlan_default_action": default,
                  "policies": [mapped for _, mapped in host_rules],
                  "vlan_policies": [mapped for _, mapped in vlan_rules]}
        for key in ("policies", "vlan_policies"):
            if not policy[key]:
                del policy[key]
        return policy

    # Decisions and assembly --------------------------------------------------

    def decisions(self, policy: dict[str, Any]) -> list[dict[str, Any]]:
        rows = []
        hosts = {h.node: str(h.interface.ip) for h in self.hosts}
        for target in self.hosts:
            for service in target.services:
                if service["protocol"] != "tcp":
                    continue
                for network in sorted(self.networks.values(), key=lambda n: n.vlan):
                    if network is target.network:
                        continue
                    sources = [("observer", f"observer in VLAN {network.vlan}", str(network.subnet.broadcast_address - 1))]
                    sources += [(h.node, h.label, str(h.interface.ip)) for h in self.hosts if h.network is network]
                    for node, label, ip in sources:
                        if len(rows) >= MAX_DECISIONS:
                            self.report.warnings.append(f"decision matrix truncated at {MAX_DECISIONS} rows")
                            return rows
                        rows.append({"source": node, "source_label": label, "source_vlan": network.vlan,
                                     "destination": target.node, "destination_ip": str(target.interface.ip),
                                     "destination_vlan": target.network.vlan, "protocol": "tcp", "port": service["port"],
                                     "action": decide(policy, source_ip=ip, destination_ip=str(target.interface.ip),
                                                      in_vlan=network.vlan, out_vlan=target.network.vlan,
                                                      port=service["port"], hosts=hosts)})
        return rows

    def run(self, source_directory: str) -> tuple[ConfigBundle, ImportReport]:
        self.report.source_directory = source_directory
        self.map_networks()
        self.map_devices()
        self.build_topology()
        self.map_clients()
        policy = self.build_policy()
        name = self.deployment.get("name") or f"unifi-import-{self.gateway.name}"
        bundle = ConfigBundle({"name": name, "nodes": self.nodes}, {"links": self.links}, policy, True, None)
        try:
            validate_bundle(bundle)
        except ConfigValidationError as exc:
            raise ImportError_(f"the mapped configuration failed Netfish validation: {exc}") from exc
        self.report.decisions = self.decisions(policy)
        self.report.baseline_hash = bundle.baseline_hash()
        return bundle, self.report


def _overlap(first: dict[str, Any], second: dict[str, Any]) -> bool:
    a, b = first.get("protocol", "any"), second.get("protocol", "any")
    if a != "any" and b != "any" and a != b:
        return False
    ports_a, ports_b = first.get("ports"), second.get("ports")
    return ports_a is None or ports_b is None or bool(set(ports_a) & set(ports_b))


def import_unifi(export_directory: str | Path, deployment: dict[str, Any] | None = None) -> tuple[ConfigBundle, ImportReport]:
    """Map a saved UniFi export to a Netfish bundle and its import report."""
    export, counts = load_export(export_directory)
    importer = UnifiImporter(export, deployment)
    bundle, report = importer.run(str(export_directory))
    report.files = counts
    return bundle, report


def write_import(bundle: ConfigBundle | None, report: ImportReport, output: str | Path) -> None:
    output = Path(output)
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("Use a new or empty output directory to preserve earlier imports")
    output.mkdir(parents=True, exist_ok=True)
    if bundle is not None:
        bundle.write(output)
        report.bundle_written = True
    (output / "import_report.json").write_text(json.dumps(report.to_dict(), indent=2, allow_nan=False) + "\n",
                                               encoding="utf-8")


def _load_deployment(path: Path | None) -> dict[str, Any] | None:
    if path is None:
        return None
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict):
        raise ValueError("deployment manifest must be a JSON object")
    unknown = set(value) - {"format_version", "name", "clients", "services", "names"}
    if unknown:
        raise ValueError(f"deployment manifest has unknown keys: {sorted(unknown)}")
    if not isinstance(value.get("services", {}), dict):
        raise ValueError("deployment services must map client names/MACs/IPs to service lists")
    return value


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="verifier import-unifi", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("export_directory", type=Path, help="directory of saved UniFi API JSON responses")
    parser.add_argument("-o", "--output", type=Path, required=True, help="new or empty directory for the Netfish bundle")
    parser.add_argument("--deployment", type=Path, help="deployment manifest with services and client selection")
    parser.add_argument("--allow-partial", action="store_true",
                        help="write the bundle even when unsupported constructs were skipped")
    args = parser.parse_args(argv)
    try:
        deployment = _load_deployment(args.deployment)
        try:
            bundle, report = import_unifi(args.export_directory, deployment)
        except ImportError_ as exc:
            print(f"verifier import-unifi: {exc}", file=sys.stderr)
            return 2
        partial = bool(report.unsupported)
        if partial and not args.allow_partial:
            report.warnings.append("bundle not written: unsupported constructs would change the modeled policy; "
                                   "review them or pass --allow-partial")
            write_import(None, report, args.output)
            for item in report.unsupported:
                print(f"unsupported: {item}", file=sys.stderr)
            print(f"Report: {args.output / 'import_report.json'}")
            return 2
        write_import(bundle, report, args.output)
        print(f"Mapped {len(report.networks)} networks, {len(report.devices)} devices, {len(report.hosts)} hosts, "
              f"{len(report.rules)} rules ({report.firewall_model}); skipped {len(report.skipped_rules)} out-of-scope rules, "
              f"{len(report.skipped_clients)} clients; {len(report.unsupported)} unsupported constructs")
        for item in report.unsupported:
            print(f"unsupported: {item}", file=sys.stderr)
        print(f"Bundle: {args.output}  Report: {args.output / 'import_report.json'}")
        return 1 if partial else 0
    except (ValueError, OSError) as exc:
        print(f"verifier import-unifi: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
