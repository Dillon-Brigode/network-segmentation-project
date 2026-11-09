"""Shared model for the platform parsers.

Every platform backend (``unifi``, ``pfsense``) reduces its export to the same
intermediate objects: routed networks, hosts attached to switch ports, and an
ordered list of ``Rule`` records. This module turns those into a Netfish
bundle (``network.json``, ``links.json``, ``policies.json``), an
``import_report.json`` that accounts for every mapped and skipped construct,
and a decision matrix of expected actions for manual validation.

The contract shared by all backends: a construct that cannot be expressed is
listed in ``unsupported`` and blocks the bundle unless ``--allow-partial`` is
given. Nothing is silently turned into a permissive expectation.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
import json
from pathlib import Path
import re
from typing import Any

from permutation_engine import ConfigBundle, ConfigValidationError, validate_bundle
from verifier.policy import decide

FORMAT_VERSION = 2
MAX_EXPANDED_PORTS = 1024
MAX_DECISIONS = 5000
NAME_PATTERN = re.compile(r"[^A-Za-z0-9_-]+")
DEPLOYMENT_KEYS = frozenset({"format_version", "name", "clients", "services", "names"})

# Protocol spellings used by the supported platforms, mapped to Netfish protocols.
PROTOCOLS = {"all": ["any"], "any": ["any"], "tcp": ["tcp"], "udp": ["udp"], "icmp": ["icmp"],
             "tcp_udp": ["tcp", "udp"], "tcp/udp": ["tcp", "udp"]}
# Rules for these protocols cannot match TCP, UDP, or ICMPv4 traffic, so leaving
# them out changes no modeled decision. They are listed as out of scope.
UNMODELED_PROTOCOLS = frozenset({"esp", "ah", "gre", "igmp", "pim", "ospf", "carp", "pfsync", "sctp", "icmpv6",
                                 "ipv6", "ipv6-icmp", "udplite", "vrrp", "eigrp", "l2tp", "etherip", "ipencap"})


class ParseError(ValueError):
    """The export cannot be mapped without guessing."""


ImportError_ = ParseError  # earlier name, kept for callers of verifier.unifi


@dataclass
class ImportReport:
    source_directory: str
    format: str = ""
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
    protocol_services: dict[str, list[dict[str, Any]]] = field(default_factory=lambda: {"mapped": [], "skipped": []})
    unsupported: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    decisions: list[dict[str, Any]] = field(default_factory=list)
    bundle_written: bool = False
    baseline_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"format_version": FORMAT_VERSION, **asdict(self)}


@dataclass
class Network:
    """One routed IPv4 network: a VLAN with the router's address in it."""
    id: str
    name: str
    vlan: int
    gateway: IPv4Interface
    kind: str = "lan"
    isolated: bool = False
    zone_id: str | None = None
    port: str | None = None      # router port carrying it, when the platform knows
    tagged: bool = True          # False when the VLAN id is synthetic (untagged on the wire)

    @property
    def subnet(self) -> IPv4Network:
        return self.gateway.network


@dataclass
class Host:
    node: str
    mac: str | None
    label: str
    interface: IPv4Interface
    network: Network
    switch: str
    port: int
    services: list[dict[str, Any]]


@dataclass
class Rule:
    """One ordered policy rule before expansion into Netfish host/VLAN rules.

    ``source`` and ``destination`` are ``("vlan", Network)`` or ``("host", Host)``.
    Rules are applied first-match in ascending ``order``.
    """
    order: tuple
    origin: str
    action: str
    protocol: str
    ports: list[int] | None
    source: tuple[str, Any]
    destination: tuple[str, Any]


def to_int(value: Any) -> int | None:
    if type(value) is int:
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value)
    return None


def to_mac(value: Any) -> str | None:
    return value.strip().lower() if isinstance(value, str) and value.strip() else None


def classify_protocol(value: Any) -> list[str] | str | None:
    """Netfish protocols for a platform spelling, ``"out_of_scope"``, or None when unknown."""
    name = str("all" if value in (None, "") else value).lower()
    if name in PROTOCOLS:
        return PROTOCOLS[name]
    return "out_of_scope" if name in UNMODELED_PROTOCOLS else None


def rules_overlap(first: dict[str, Any], second: dict[str, Any]) -> bool:
    a, b = first.get("protocol", "any"), second.get("protocol", "any")
    if a != "any" and b != "any" and a != b:
        return False
    ports_a, ports_b = first.get("ports"), second.get("ports")
    return ports_a is None or ports_b is None or bool(set(ports_a) & set(ports_b))


class ConfigImporter:
    """Base for platform backends: naming, hosts, policy expansion, decisions, assembly."""

    FORMAT = ""
    LABEL = ""
    ASSUMPTIONS: tuple[str, ...] = ()
    # Linux interface names hold 15 characters: "<node>-eth0.4094" for the router,
    # "<node>-eth<port>" with up to three port digits for switches, "<node>-eth0" for hosts.
    NAME_LIMITS = {"router": 5, "switch": 8, "host": 10}

    def __init__(self, deployment: dict[str, Any] | None = None):
        self.deployment = deployment or {}
        self.report = ImportReport("", format=self.FORMAT, assumptions=list(self.ASSUMPTIONS))
        self.networks: dict[str, Network] = {}
        self.by_vlan: dict[int, Network] = {}
        self.hosts: list[Host] = []
        self.names: set[str] = set()
        self.nodes: list[dict[str, Any]] = []
        self.links: list[dict[str, Any]] = []
        self.used_addresses: set[IPv4Address] = set()

    # Names -------------------------------------------------------------------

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

    # Deployment --------------------------------------------------------------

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
                services.extend(self._service_entries(entries, key))
        return services

    @staticmethod
    def _service_entries(entries: Any, key: Any) -> list[dict[str, Any]]:
        services = []
        for entry in entries or []:
            protocol, port = entry.get("protocol", "tcp"), to_int(entry.get("port"))
            if protocol not in ("tcp", "udp") or port is None or not 1 <= port <= 65535:
                raise ParseError(f"deployment service for {key!r} needs protocol tcp/udp and a port 1..65535")
            services.append({"name": entry.get("name") or f"{protocol}-{port}", "protocol": protocol, "port": port})
        return services

    # Hosts -------------------------------------------------------------------

    def add_host(self, label: str, mac: str | None, ip: IPv4Address, network: Network, switch: str, port: int,
                 candidates: set[str], extra_services: list[dict[str, Any]] | None = None) -> Host:
        """Create the host node, its access link, and its report entry."""
        self.used_addresses.add(ip)
        node = self._name(str(label), f"h{len(self.hosts) + 1}")
        services = self._services_for(candidates | {node.lower()})
        for service in extra_services or []:
            if service not in services:
                services.append(service)
        host = Host(node, mac, str(label), IPv4Interface(f"{ip}/{network.subnet.prefixlen}"), network, switch, port, services)
        self.hosts.append(host)
        entry = {"name": node, "type": "host", "ip": str(host.interface), "default_route": f"via {network.gateway.ip}",
                 "role": f"{self.LABEL} client {label}", "services": services}
        if mac:
            entry["mac"] = mac
        self.nodes.append(entry)
        self.links.append({"node1": node, "node2": switch, "node1_port": 0, "node1_interface": f"{node}-eth0",
                           "node2_port": port, "node2_interface": f"{switch}-eth{port}",
                           "node2_switch_port": {"mode": "access", "vlan": network.vlan}})
        self.report.hosts.append({"node": node, "source_name": label, "mac": mac, "ip": str(host.interface),
                                  "vlan": network.vlan, "attached_to": switch, "port": port, "services": services})
        return host

    # Policy ------------------------------------------------------------------

    def _ports(self, text: Any, origin: str) -> list[int] | None | str:
        """Parse '80', '80,443', '1000-1010', '8000:8002'; return a reason string when unsupported."""
        if text in (None, "", "any"):
            return None
        ports: set[int] = set()
        for part in re.split(r"[,\s]+", str(text).strip()):
            if not part:
                continue
            bounds = re.split(r"[-:]", part, maxsplit=1)
            if len(bounds) == 2:
                low, high = (to_int(p) for p in bounds)
                if low is None or high is None or not 1 <= low <= high <= 65535:
                    return f"{origin}: invalid port range {part!r}"
                if high - low + 1 > MAX_EXPANDED_PORTS:
                    return f"{origin}: port range {part} spans more than {MAX_EXPANDED_PORTS} ports"
                ports.update(range(low, high + 1))
            else:
                port = to_int(part)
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

    def compile_policy(self, rules: list[Rule], default: str) -> dict[str, Any]:
        """Expand ordered rules into Netfish host and VLAN rules, refusing inexpressible orderings."""
        rules = sorted(rules, key=lambda rule: rule.order)
        host_rules, vlan_rules = [], []
        host_by_node = {h.node: h for h in self.hosts}
        for rule in rules:
            (src_kind, src), (dst_kind, dst) = rule.source, rule.destination
            ports = {"ports": rule.ports} if rule.ports else {}
            if src_kind == "vlan" and dst_kind == "vlan":
                if src is dst:
                    continue
                vlan_rules.append((rule, {"source_vlan": src.vlan, "destination_vlan": dst.vlan, "protocol": rule.protocol,
                                          **ports, "action": rule.action}))
            elif src_kind == "host" and dst_kind == "host":
                if src.network is dst.network:
                    continue
                host_rules.append((rule, {"source": src.node, "destination": dst.node, "protocol": rule.protocol,
                                          **ports, "action": rule.action}))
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
                                                      **ports, "action": rule.action}))
        # Netfish evaluates host rules before VLAN rules; detect orderings that cannot be expressed.
        reported = set()
        for host_rule, mapped in host_rules:
            src, dst = host_by_node[mapped["source"]], host_by_node[mapped["destination"]]
            for vlan_rule, vmapped in vlan_rules:
                if vlan_rule.order >= host_rule.order or vmapped["action"] == mapped["action"]:
                    continue
                if (vmapped["source_vlan"], vmapped["destination_vlan"]) != (src.network.vlan, dst.network.vlan):
                    continue
                if not rules_overlap(vmapped, mapped):
                    continue
                message = (f"{host_rule.origin} is ordered after {vlan_rule.origin} with the opposite action for the same "
                           "traffic; Netfish evaluates host rules first, so this order cannot be expressed")
                if message not in reported:
                    reported.add(message)
                    self.report.unsupported.append(message)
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
        """Expected action for each declared TCP service from every other VLAN."""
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

    def assemble(self, name: str, policy: dict[str, Any],
                 protocol_services: dict[str, Any] | None = None) -> tuple[ConfigBundle, ImportReport]:
        network = {"name": name, "nodes": self.nodes}
        if protocol_services:
            network["protocol_services"] = protocol_services
        bundle = ConfigBundle(network, {"links": self.links}, policy, True, None)
        try:
            validate_bundle(bundle)
        except ConfigValidationError as exc:
            raise ParseError(f"the mapped configuration failed Netfish validation: {exc}") from exc
        self.report.decisions = self.decisions(policy)
        self.report.baseline_hash = bundle.baseline_hash()
        return bundle, self.report


def decision_matrix(report: ImportReport | dict[str, Any]) -> dict[tuple, str]:
    """``{(source, source_vlan, destination, port): action}`` for comparing two imports."""
    rows = report["decisions"] if isinstance(report, dict) else report.decisions
    return {(row["source"], row["source_vlan"], row["destination"], row["port"]): row["action"] for row in rows}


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


def load_deployment(path: str | Path | None, extra_keys: frozenset[str] = frozenset()) -> dict[str, Any] | None:
    if path is None:
        return None
    value = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict):
        raise ValueError("deployment manifest must be a JSON object")
    unknown = set(value) - DEPLOYMENT_KEYS - extra_keys
    if unknown:
        raise ValueError(f"deployment manifest has unknown keys: {sorted(unknown)}")
    if not isinstance(value.get("services", {}), dict):
        raise ValueError("deployment services must map client names/MACs/IPs to service lists")
    return value
