"""Import a pfSense configuration backup into a Netfish configuration bundle.

The input is a pfSense ``config.xml`` (Diagnostics > Backup & Restore), given
directly or as a directory that holds it. The directory may also hold a DHCP
lease file so that dynamically addressed clients become hosts:

    config.xml        the configuration backup (required)
    dhcpd.leases      ISC DHCP leases, /var/dhcpd/var/db/dhcpd.leases (optional)
    dhcp4.leases      Kea DHCPv4 leases, /var/lib/kea/dhcp4.leases (optional)

What is read: assigned interfaces and VLANs, interface groups, host, network
and port aliases, filter rules (interface, interface-group and floating),
DHCP static mappings, and the UPnP, IGMP proxy, Avahi and NAT port-forward
settings that correspond to the lab's ``protocol_services`` section.

pfSense evaluates rules on the interface where traffic enters, first match
wins, and blocks whatever no rule passes. Quick floating rules are evaluated
first, then interface-group rules, then the interface's own rules; a floating
rule without quick applies only when none of those matched, and among such
rules the last match wins. The parser reproduces that order.

    python3 -m parsers import config.xml --deployment deployment.json -o OUT_DIR

A configuration backup does not describe switches or which clients exist, so
the topology is one modeled switch per router port and hosts come from static
mappings, leases, and the deployment manifest. The field mapping follows the
pfSense configuration format; validate representative decisions against the
firewall before relying on labels derived from an import.
"""
from __future__ import annotations

import csv
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
import io
from pathlib import Path
import re
from typing import Any
import xml.etree.ElementTree as ET

from permutation_engine import ConfigBundle

from .common import ConfigImporter, ImportReport, Network, ParseError, Rule, classify_protocol, to_int, to_mac

__all__ = ["PfSenseImporter", "import_pfsense", "load_export"]

DEPLOYMENT_KEYS = frozenset({"hosts", "vlan_ids"})
LEASE_FILES = ("dhcpd.leases", "dhcp4.leases", "kea-leases4.csv")
DYNAMIC_ADDRESSING = frozenset({"dhcp", "pppoe", "pptp", "l2tp", "ppp"})
VIRTUAL_PORT_PREFIXES = ("ovpn", "tun_wg", "wg", "ipsec", "enc", "gif", "gre", "ppp", "l2tp", "pptp")
MAX_ROUTER_PORTS = 10
PORT_SPEC = re.compile(r"^\d{1,5}(-\d{1,5})?$")
ASSUMPTIONS = (
    "Each assigned interface with a static IPv4 address and no upstream gateway is a routed network; "
    "interfaces addressed by DHCP/PPPoE or with a gateway are WAN-side and outside the scope.",
    "A VLAN interface keeps its 802.1Q tag. An interface assigned directly to a port is untagged on the "
    "wire and receives a synthetic VLAN id (the lowest unused, or the deployment manifest's vlan_ids); "
    "every network becomes a tagged router subinterface in the bundle.",
    "The backup does not describe switches. Each router port is modeled as one switch connected by a trunk "
    "carrying that port's VLANs, with every host on an access port of its network's VLAN.",
    "Hosts are DHCP static mappings, active leases from an optional lease file, and hosts declared in the "
    "deployment manifest; other clients are unknown to the import.",
    "Rules apply where traffic enters the firewall, first match wins, and unmatched traffic is blocked. "
    "Order: quick floating rules, interface-group rules, interface rules, then floating rules without "
    "quick (last match wins among those).",
    "A rule's source is limited to addresses of the interface it is evaluated on; spoofed sources are not modeled.",
    "Pass rules keep state, so only NEW connections are policy-checked; rules to the firewall itself, WAN "
    "rules, IPv6, NAT translation, traffic shaping, and policy routing are outside this scope.",
    "Addresses outside every modeled network are WAN-side and are dropped from rule endpoints.",
)


# Loading ---------------------------------------------------------------------

def _text(element: ET.Element | None, tag: str) -> str | None:
    if element is None:
        return None
    child = element.find(tag)
    if child is None or child.text is None or not child.text.strip():
        return None
    return child.text.strip()


def _flag(element: ET.Element | None, tag: str) -> bool:
    return element is not None and element.find(tag) is not None


def parse_xml(text: str, label: str = "config.xml") -> ET.Element:
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ParseError(f"{label} declares a DTD or entities, which a pfSense backup never contains")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ParseError(f"{label} is not well-formed XML: {exc}") from exc
    if root.tag == "opnsense":
        raise ParseError(f"{label} is an OPNsense configuration; only pfSense backups are supported")
    if root.tag != "pfsense":
        raise ParseError(f"{label} has root element <{root.tag}>, not <pfsense>")
    if _flag(root, "encrypted") or root.find("interfaces") is None:
        raise ParseError(f"{label} has no <interfaces> section; export an unencrypted full backup")
    return root


def parse_leases(text: str) -> list[dict[str, Any]]:
    """Active IPv4 leases from an ISC ``dhcpd.leases`` or Kea ``dhcp4.leases`` file."""
    leases: dict[str, dict[str, Any]] = {}
    if text.lstrip().startswith("address,"):
        for row in csv.DictReader(io.StringIO(text)):
            address = (row.get("address") or "").strip()
            if not address:
                continue
            if (row.get("state") or "0").strip() == "0" and (row.get("valid_lifetime") or "1").strip() != "0":
                leases[address] = {"ip": address, "mac": to_mac(row.get("hwaddr")),
                                   "hostname": (row.get("hostname") or "").strip().rstrip(".") or None}
            else:
                leases.pop(address, None)
        return list(leases.values())
    for match in re.finditer(r"lease\s+(\d+\.\d+\.\d+\.\d+)\s*\{(.*?)\}", text, re.S):
        address, body = match.groups()
        state = re.search(r"^\s*binding state (\w+);", body, re.M)
        if state is None or state.group(1) != "active":
            leases.pop(address, None)
            continue
        mac = re.search(r"hardware ethernet ([0-9A-Fa-f:]+);", body)
        hostname = re.search(r'client-hostname "([^"]*)";', body)
        leases[address] = {"ip": address, "mac": to_mac(mac.group(1)) if mac else None,
                           "hostname": hostname.group(1) if hostname and hostname.group(1) else None}
    return list(leases.values())


def load_export(source: str | Path) -> tuple[ET.Element, list[dict[str, Any]], dict[str, int]]:
    """Read ``config.xml`` (a file, or a directory containing it) and any lease file beside it."""
    source = Path(source)
    if source.is_dir():
        config = source / "config.xml"
        if not config.is_file():
            candidates = sorted(source.glob("*.xml"))
            if len(candidates) != 1:
                raise ParseError(f"{source / 'config.xml'} is required")
            config = candidates[0]
        directory = source
    elif source.is_file():
        config, directory = source, None
    else:
        raise ParseError(f"{source} is not a file or directory")
    root = parse_xml(config.read_text(encoding="utf-8-sig"), config.name)
    leases: list[dict[str, Any]] = []
    counts = {"config": 1}
    if directory is not None:
        for name in LEASE_FILES:
            path = directory / name
            if path.is_file():
                found = parse_leases(path.read_text(encoding="utf-8-sig", errors="replace"))
                counts[name] = len(found)
                leases.extend(found)
    for section, tag in (("interfaces", None), ("filter", "rule"), ("aliases", "alias"), ("vlans", "vlan"), ("nat", "rule")):
        element = root.find(section)
        counts[section] = 0 if element is None else len(list(element) if tag is None else element.findall(tag))
    return root, leases, counts


# Mapping ---------------------------------------------------------------------

class Side:
    """One side of a rule: every address, or a list of endpoints, possibly negated."""

    def __init__(self, any_: bool = False, endpoints: list[tuple[str, Any]] | None = None,
                 negated: bool = False, scope: str | None = None):
        self.any = any_
        self.endpoints = endpoints or []
        self.negated = negated
        self.scope = scope  # reason the side is outside the modeled scope, when it is

    def networks(self) -> list[Network]:
        return [value for kind, value in self.endpoints if kind == "vlan"]


class PfSenseImporter(ConfigImporter):
    FORMAT = "pfsense"
    LABEL = "pfSense"
    ASSUMPTIONS = ASSUMPTIONS

    def __init__(self, root: ET.Element, deployment: dict[str, Any] | None = None,
                 leases: list[dict[str, Any]] | None = None):
        super().__init__(deployment)
        self.root = root
        self.leases = leases or []
        self.router: str | None = None
        self.interface_keys: list[str] = []
        self.switch_of: dict[str, str] = {}          # router port -> switch node
        self.next_port: dict[str, int] = {}          # switch node -> next free access port
        self.groups: dict[str, list[str]] = {}
        self.aliases: dict[str, tuple[str, str]] = {}
        for entry in root.findall("./ifgroups/ifgroupentry"):
            name = _text(entry, "ifname")
            if name:
                self.groups[name] = (_text(entry, "members") or "").split()
        for alias in root.findall("./aliases/alias"):
            name = _text(alias, "name")
            if name:
                self.aliases[name] = (_text(alias, "type") or "", _text(alias, "address") or "")

    # Interfaces --------------------------------------------------------------

    def map_interfaces(self) -> None:
        vlan_of = {}
        for vlan in self.root.findall("./vlans/vlan"):
            parent, tag = _text(vlan, "if"), to_int(_text(vlan, "tag"))
            if parent and tag is not None:
                vlan_of[_text(vlan, "vlanif") or f"{parent}.{tag}"] = (parent, tag)
        requested = self.deployment.get("vlan_ids", {})
        pending = []
        for element in self.root.find("interfaces"):
            key = element.tag
            self.interface_keys.append(key)
            name = _text(element, "descr") or key.upper()
            port, address = _text(element, "if"), _text(element, "ipaddr")

            def skip(reason):
                self.report.skipped_networks.append({"name": name, "interface": key, "reason": reason})

            if not _flag(element, "enable"):
                skip("disabled")
                continue
            if port is None:
                skip("no assigned port")
                continue
            if address is None:
                skip("no IPv4 address")
                continue
            if address.lower() in DYNAMIC_ADDRESSING:
                skip(f"addressed by {address}, so it is WAN-side")
                continue
            if _text(element, "gateway"):
                skip("has an upstream gateway, so it is WAN-side")
                continue
            if port.startswith(VIRTUAL_PORT_PREFIXES):
                skip(f"port {port} is a VPN or tunnel interface")
                continue
            if port.startswith("bridge"):
                self.report.unsupported.append(f"interface {name!r} is assigned to {port}; bridged interfaces are not modeled")
                continue
            try:
                gateway = IPv4Interface(f"{address}/{_text(element, 'subnet') or ''}")
            except ValueError:
                skip("no valid IPv4 address and subnet")
                continue
            if gateway.network.prefixlen > 30:
                skip("subnet smaller than /30")
                continue
            parent, tag = vlan_of.get(port, (port, None))
            if "." in port and tag is None:
                self.report.unsupported.append(f"interface {name!r} uses {port}, which has no entry under <vlans>")
                continue
            if tag is None:
                tag = to_int(requested.get(key, requested.get(name)))
                if (key in requested or name in requested) and (tag is None or not 1 <= tag <= 4094):
                    raise ParseError(f"deployment vlan_ids entry for {name!r} must be a VLAN id from 1 to 4094")
                pending.append((key, name, gateway, parent, tag))
            elif not 1 <= tag <= 4094:
                self.report.unsupported.append(f"interface {name!r} has invalid VLAN tag {tag}")
            else:
                self._add_network(key, name, tag, gateway, parent, True)
        # Untagged interfaces: explicit ids first, then the lowest ids nothing else uses.
        for key, name, gateway, parent, tag in sorted(pending, key=lambda item: item[4] is None):
            if tag is None:
                tag = next(v for v in range(1, 4095) if v not in self.by_vlan)
                self.report.warnings.append(f"interface {name!r} is untagged on {parent}; modeled as VLAN {tag} "
                                            "(set vlan_ids in the deployment manifest to choose the id)")
            self._add_network(key, name, tag, gateway, parent, False)
        order = {key: index for index, key in enumerate(self.interface_keys)}
        self.networks = dict(sorted(self.networks.items(), key=lambda item: order[item[0]]))
        self.report.networks.sort(key=lambda entry: order[entry["interface"]])
        if len(self.networks) < 2:
            raise ParseError("at least two routed LAN interfaces with static IPv4 addresses are required")

    def _add_network(self, key, name, vlan, gateway, port, tagged) -> None:
        if vlan in self.by_vlan:
            self.report.unsupported.append(f"interfaces {self.by_vlan[vlan].name!r} and {name!r} both map to VLAN {vlan}")
            return
        for other in self.networks.values():
            if other.subnet.overlaps(gateway.network):
                self.report.unsupported.append(f"interfaces {other.name!r} and {name!r} have overlapping subnets")
                return
        network = Network(key, name, vlan, gateway, "lan", False, None, port, tagged)
        self.networks[key] = self.by_vlan[vlan] = network
        self.used_addresses.add(gateway.ip)
        self.report.networks.append({"interface": key, "name": name, "vlan": vlan, "gateway": str(gateway),
                                     "port": port, "tagged": tagged, "kind": "lan"})

    def build_topology(self) -> None:
        hostname = _text(self.root.find("system"), "hostname") or "pfSense"
        self.router = self._name(hostname, "fw", "router")
        self.nodes.append({"name": self.router, "type": "router"})
        self.report.devices.append({"source_name": hostname, "node": self.router, "role": "gateway"})
        ports: dict[str, list[Network]] = {}
        for network in self.networks.values():
            ports.setdefault(network.port, []).append(network)
        if len(ports) > MAX_ROUTER_PORTS:
            raise ParseError(f"{len(ports)} router ports carry modeled networks; at most {MAX_ROUTER_PORTS} are supported")
        for index, (port, networks) in enumerate(ports.items()):
            switch = self._name(port, f"sw{index + 1}", "switch")
            self.switch_of[port], self.next_port[switch] = switch, 1
            networks = sorted(networks, key=lambda n: n.vlan)
            self.nodes.append({"name": switch, "type": "switch"})
            self.links.append({"node1": self.router, "node2": switch,
                               "node1_port": index, "node1_interface": f"{self.router}-eth{index}",
                               "node2_port": 0, "node2_interface": f"{switch}-eth0",
                               "node2_switch_port": {"mode": "trunk", "allowed_vlans": [n.vlan for n in networks]},
                               "node1_vlan_interfaces": [{"vlan": n.vlan, "ip": str(n.gateway)} for n in networks]})
            self.report.devices.append({"source_name": port, "node": switch, "role": "modeled switch",
                                        "vlans": [n.vlan for n in networks]})

    # Hosts -------------------------------------------------------------------

    def _candidates(self) -> list[dict[str, Any]]:
        found = []
        dhcpd = self.root.find("dhcpd")
        for section in ([] if dhcpd is None else dhcpd):
            for entry in section.findall("staticmap"):
                found.append({"label": _text(entry, "hostname") or _text(entry, "descr"), "mac": to_mac(_text(entry, "mac")),
                              "ip": _text(entry, "ipaddr"), "origin": f"static mapping on {section.tag}"})
        for lease in self.leases:
            found.append({"label": lease.get("hostname"), "mac": lease.get("mac"), "ip": lease.get("ip"),
                          "origin": "DHCP lease"})
        declared = self.deployment.get("hosts", [])
        if not isinstance(declared, list) or any(not isinstance(entry, dict) for entry in declared):
            raise ParseError("deployment hosts must be a list of objects with name and ip")
        for entry in declared:
            if not entry.get("name") or not entry.get("ip"):
                raise ParseError("each deployment host needs a name and an ip")
            found.append({"label": str(entry["name"]), "mac": to_mac(entry.get("mac")), "ip": str(entry["ip"]),
                          "origin": "deployment manifest", "declared": True,
                          "services": self._service_entries(entry.get("services"), entry["name"])})
        return found

    def map_hosts(self) -> None:
        by_ip: dict[IPv4Address, dict[str, Any]] = {}
        for candidate in self._candidates():
            label = candidate["label"] or candidate["mac"] or candidate["ip"] or "?"

            def skip(reason):
                self.report.skipped_clients.append({"label": label, "mac": candidate["mac"], "reason": reason})

            try:
                ip = IPv4Address(candidate["ip"])
            except (TypeError, ValueError):
                skip(f"{candidate['origin']} without an IPv4 address")
                continue
            if ip in by_ip:
                known = by_ip[ip]
                if candidate["mac"] and known["mac"] and candidate["mac"] != known["mac"]:
                    skip(f"{ip} is already assigned to {known['label']}")
                else:  # the same client seen again, e.g. a lease for a static mapping
                    known["mac"] = known["mac"] or candidate["mac"]
                    known["services"] = known.get("services", []) + candidate.get("services", [])
                    if candidate.get("declared"):
                        known["label"], known["declared"] = candidate["label"], True
                continue
            network = next((n for n in self.networks.values() if ip in n.subnet), None)
            if network is None:
                skip(f"{ip} is in no modeled network")
                continue
            if ip in self.used_addresses or ip in (network.subnet.network_address, network.subnet.broadcast_address):
                skip(f"{ip} is the firewall's or a reserved address")
                continue
            by_ip[ip] = {**candidate, "label": label, "ip_value": ip, "network": network}
        for ip, candidate in by_ip.items():
            label, mac = candidate["label"], candidate["mac"]
            candidates = {str(label).lower(), str(ip)} | ({mac} if mac else set())
            if not candidate.get("declared") and not self._selected(candidates):
                continue
            switch = self.switch_of[candidate["network"].port]
            port = self.next_port[switch]
            self.next_port[switch] = port + 1
            self.add_host(str(label), mac, ip, candidate["network"], switch, port, candidates, candidate.get("services"))
        if not self.hosts:
            raise ParseError("no host could be modeled; add DHCP static mappings, a lease file, or deployment hosts")

    # Aliases and rule endpoints ----------------------------------------------

    def _alias_tokens(self, text: str, kinds: tuple[str, ...], origin: str, seen: tuple[str, ...] = ()) -> list[str] | str:
        tokens = []
        for token in text.split():
            if token in self.aliases:
                kind, value = self.aliases[token]
                if token in seen:
                    return f"{origin}: alias {token!r} refers to itself"
                if kind not in kinds:
                    return f"{origin}: alias {token!r} of type {kind!r} is not modeled here"
                nested = self._alias_tokens(value, kinds, origin, seen + (token,))
                if isinstance(nested, str):
                    return nested
                tokens.extend(nested)
            else:
                tokens.append(token)
        return tokens

    def _address_endpoints(self, text: str, origin: str) -> list[tuple[str, Any]] | str:
        """Endpoints for literals and host/network aliases; addresses outside modeled networks are dropped."""
        tokens = self._alias_tokens(text, ("host", "network"), origin)
        if isinstance(tokens, str):
            return tokens
        endpoints: list[tuple[str, Any]] = []
        for token in tokens:
            try:
                network = IPv4Network(token, strict=False)
            except ValueError:
                return f"{origin}: address {token!r} is not an IPv4 address or network (hostnames and ranges are not modeled)"
            if network.prefixlen == 32:
                host = next((h for h in self.hosts if h.interface.ip == network.network_address), None)
                if host is not None:
                    endpoints.append(("host", host))
                elif any(network.network_address in n.subnet for n in self.networks.values()):
                    return (f"{origin}: address {token} is not a modeled host; declare it under hosts in the "
                            "deployment manifest")
                continue
            covered = [n for n in self.networks.values() if n.subnet.subnet_of(network)]
            if any(n.subnet.overlaps(network) for n in self.networks.values() if n not in covered):
                return f"{origin}: {token} covers only part of a modeled network"
            endpoints.extend(("vlan", n) for n in covered)
        unique = []
        for endpoint in endpoints:
            if not any(endpoint[1] is other[1] for other in unique):
                unique.append(endpoint)
        return unique

    def _side(self, element: ET.Element | None, origin: str, label: str) -> Side | str:
        if element is None or _flag(element, "any"):
            return Side(any_=True)
        negated = _flag(element, "not")
        name = _text(element, "network")
        if name is not None:
            if name == "(self)" or (name.endswith("ip") and name[:-2] in self.interface_keys):
                return Side(scope=f"{label} is the firewall itself")
            if name in self.networks:
                return Side(endpoints=[("vlan", self.networks[name])], negated=negated)
            if name in self.interface_keys or name in ("pppoe", "l2tp", "openvpn", "wan"):
                return Side(negated=negated, scope=None if negated else f"{label} network {name!r} is not a modeled network")
            return f"{origin}: {label} network {name!r} is not an interface of this configuration"
        address = _text(element, "address")
        if address is None:
            return Side(any_=True)
        endpoints = self._address_endpoints(address, origin)
        if isinstance(endpoints, str):
            return endpoints
        if negated and any(kind == "host" for kind, _ in endpoints):
            return f"{origin}: a negated {label} that names individual hosts is not modeled"
        if not endpoints and not negated:
            return Side(scope=f"{label} {address!r} is outside every modeled network")
        return Side(endpoints=endpoints, negated=negated)

    def _entering(self, side: Side, network: Network) -> list[tuple[str, Any]]:
        """Endpoints of ``side`` located in ``network``."""
        if side.any:
            return [("vlan", network)]
        if side.negated:
            return [] if network in side.networks() else [("vlan", network)]
        return [(kind, value) for kind, value in side.endpoints
                if (value if kind == "vlan" else value.network) is network]

    def _beyond(self, side: Side, network: Network) -> list[tuple[str, Any]]:
        """Endpoints of ``side`` in every modeled network other than ``network``."""
        others = [n for n in self.networks.values() if n is not network]
        if side.any:
            return [("vlan", n) for n in others]
        if side.negated:
            return [("vlan", n) for n in others if n not in side.networks()]
        return [(kind, value) for kind, value in side.endpoints
                if (value if kind == "vlan" else value.network) is not network]

    # Rules -------------------------------------------------------------------

    def _rules(self) -> list[Rule]:
        rules: list[Rule] = []
        for index, element in enumerate(self.root.findall("./filter/rule")):
            floating = (_text(element, "floating") or "").lower() == "yes"
            listed = [name for name in (_text(element, "interface") or "").split(",") if name]
            where = "floating" if floating else ",".join(listed) or "?"
            origin = f"filter rule #{index + 1} [{where}] {_text(element, 'descr') or ''!r}"

            def skip(reason):
                self.report.skipped_rules.append({"origin": origin, "severity": "out_of_scope", "reason": reason})

            if _flag(element, "disabled"):
                skip("disabled")
                continue
            if (_text(element, "ipprotocol") or "inet") == "inet6":
                skip("IPv6 only")
                continue
            kind = (_text(element, "type") or "pass").lower()
            if kind == "match":
                skip("match rules shape traffic and decide nothing")
                continue
            action = {"pass": "allow", "block": "deny", "reject": "deny"}.get(kind)
            if action is None:
                self.report.unsupported.append(f"{origin}: unknown rule type {kind!r}")
                continue
            quick = not floating or (_text(element, "quick") or "").lower() == "yes"
            direction = (_text(element, "direction") or "any").lower() if floating else "in"
            if direction not in ("in", "out", "any"):
                self.report.unsupported.append(f"{origin}: unknown direction {direction!r}")
                continue
            grouped = any(name in self.groups for name in listed)
            interfaces: list[str] = []
            for name in listed or (list(self.interface_keys) if floating else []):
                interfaces.extend(self.groups.get(name, [name]))
            unknown = [name for name in interfaces if name not in self.interface_keys]
            if unknown:
                self.report.unsupported.append(f"{origin}: interface {unknown[0]!r} is not an interface or interface group")
                continue
            modeled = [self.networks[name] for name in dict.fromkeys(interfaces) if name in self.networks]
            if not modeled:
                skip("applies only to interfaces outside the modeled networks")
                continue
            protocols = classify_protocol(_text(element, "protocol"))
            if protocols == "out_of_scope":
                skip(f"protocol {_text(element, 'protocol')!r} is outside the modeled TCP/UDP/ICMP scope")
                continue
            if protocols is None:
                self.report.unsupported.append(f"{origin}: protocol {_text(element, 'protocol')!r} is not modeled")
                continue
            problem = None
            source_element, destination_element = element.find("source"), element.find("destination")
            if _text(element, "sched"):
                problem = "scheduled rules are not modeled"
            elif _text(element, "tag") or _text(element, "tagged"):
                problem = "packet tag matching is not modeled"
            elif _text(element, "os"):
                problem = "operating-system matching is not modeled"
            elif _text(source_element, "port"):
                problem = "source port matching is not modeled"
            elif (_text(element, "statetype") or "keep state") == "none":
                problem = "stateless rules are not modeled"
            if problem:
                self.report.unsupported.append(f"{origin}: {problem}")
                continue
            ports = None
            port_text = _text(destination_element, "port")
            if port_text is not None:
                tokens = self._alias_tokens(port_text, ("port",), origin)
                ports = tokens if isinstance(tokens, str) else self._ports(" ".join(tokens), origin)
                if isinstance(ports, str):
                    self.report.unsupported.append(ports)
                    continue
                if protocols[0] in ("any", "icmp"):
                    self.report.unsupported.append(f"{origin}: destination ports require a TCP/UDP protocol")
                    continue
            source = self._side(source_element, origin, "source")
            destination = self._side(destination_element, origin, "destination")
            if isinstance(source, str) or isinstance(destination, str):
                self.report.unsupported.append(source if isinstance(source, str) else destination)
                continue
            if source.scope or destination.scope:
                skip(source.scope or destination.scope)
                continue
            pairs: list[tuple[tuple[str, Any], tuple[str, Any]]] = []
            for network in modeled:
                found = []
                if direction in ("in", "any"):
                    found += [(s, d) for s in self._entering(source, network) for d in self._beyond(destination, network)]
                if direction in ("out", "any"):
                    found += [(s, d) for s in self._beyond(source, network) for d in self._entering(destination, network)]
                for pair in found:
                    if not any(pair[0][1] is p[0][1] and pair[1][1] is p[1][1] for p in pairs):
                        pairs.append(pair)
            if not pairs:
                skip("matches no traffic forwarded between modeled networks")
                continue
            if _text(element, "gateway"):
                self.report.warnings.append(f"{origin}: policy routing via {_text(element, 'gateway')} is not modeled; "
                                            "traffic to directly connected networks is assumed to bypass it")
            if protocols == ["icmp"] and _text(element, "icmptype") not in (None, "any"):
                self.report.warnings.append(f"{origin}: ICMP type {_text(element, 'icmptype')!r} is not modeled; "
                                            "the rule matches all ICMP")
            # Quick floating, interface group, interface, then non-quick floating (last match wins).
            phase = 3 if not quick else 0 if floating else 1 if grouped else 2
            for protocol in protocols:
                for src, dst in pairs:
                    rules.append(Rule((phase, -index if phase == 3 else index, len(rules)), origin, action, protocol,
                                      ports, src, dst))
        return rules

    # Protocol services -------------------------------------------------------

    def _service_skip(self, service: str, reason: str) -> None:
        self.report.protocol_services["skipped"].append({"service": service, "reason": reason})

    def _package(self, name: str) -> ET.Element | None:
        return self.root.find(f"./installedpackages/{name}/config")

    def map_protocol_services(self) -> dict[str, Any]:
        section: dict[str, Any] = {}
        for name, mapper in (("upnp", self._upnp), ("igmp_proxy", self._igmp_proxy),
                             ("mdns_reflector", self._mdns), ("nat_reflection", self._nat_reflection)):
            value = mapper()
            if value:
                section[name] = value
                self.report.protocol_services["mapped"].append({"service": name, "value": value})
        return section

    def _upnp(self) -> dict[str, Any] | None:
        config = self._package("miniupnpd")
        if config is None or (_text(config, "enable") or "").lower() not in ("on", "yes"):
            return None
        permissions = []
        entries = sorted((to_int(child.tag[8:]) or 0, child.text or "") for child in config
                         if child.tag.startswith("permuser") and (child.text or "").strip())
        for number, line in entries:
            parts = line.split()
            scope = None
            if len(parts) != 4 or parts[0] not in ("allow", "deny") or not PORT_SPEC.match(parts[1]) or not PORT_SPEC.match(parts[3]):
                self._service_skip("upnp", f"permission {number} {line!r} is not 'allow|deny ports address/mask ports'")
                return None
            try:
                network = IPv4Network(parts[2], strict=False)
            except ValueError:
                self._service_skip("upnp", f"permission {number} has an invalid address {parts[2]!r}")
                return None
            if network.prefixlen != 0:
                match = next((n for n in self.networks.values() if n.subnet == network), None)
                if match is None:
                    self._service_skip("upnp", f"permission {number} applies to {parts[2]}, which is not exactly one "
                                               "modeled network")
                    return None
                scope = match.vlan
            permissions.append({"action": parts[0], "vlan": scope, "external_ports": parts[1], "internal_ports": parts[3]})
        if (_text(config, "permdefault") or "").lower() in ("on", "yes"):
            permissions.append({"action": "deny", "vlan": None, "external_ports": "0-65535", "internal_ports": "0-65535"})
        if not permissions:
            permissions.append({"action": "allow", "vlan": None, "external_ports": "0-65535", "internal_ports": "0-65535"})
        listening = [name for name in (_text(config, "iface_array") or "").split(",") if name]
        outside = [n.name for key, n in self.networks.items() if listening and key not in listening]
        if outside:
            self.report.warnings.append("UPnP listens only on some interfaces; the bundle cannot express that clients in "
                                        f"{', '.join(outside)} get no answer")
        return {"router": self.router, "secure_mode": (_text(config, "sec_mode") or "").lower() in ("on", "yes"),
                "permissions": permissions}

    def _igmp_proxy(self) -> dict[str, Any] | None:
        entries = self.root.findall("./igmpproxy/igmpentry")
        if not entries:
            return None
        upstream = [_text(e, "ifname") for e in entries if _text(e, "type") == "upstream"]
        downstream = [_text(e, "ifname") for e in entries if _text(e, "type") == "downstream"]
        if len(upstream) != 1 or upstream[0] not in self.networks:
            self._service_skip("igmp_proxy", f"upstream interface {upstream[0] if upstream else None!r} is not one modeled network")
            return None
        modeled = [name for name in dict.fromkeys(downstream) if name in self.networks and name != upstream[0]]
        if not modeled:
            self._service_skip("igmp_proxy", "no downstream interface is a modeled network")
            return None
        return {"router": self.router, "upstream_vlan": self.networks[upstream[0]].vlan,
                "downstream": [{"vlan": self.networks[name].vlan} for name in modeled]}

    def _mdns(self) -> dict[str, Any] | None:
        config = self._package("avahi")
        if config is None or (_text(config, "enable") or "").lower() not in ("on", "yes"):
            return None
        if (_text(config, "reflection") or "").lower() not in ("on", "yes"):
            self._service_skip("mdns_reflector", "Avahi is enabled without reflection")
            return None
        denied = set((_text(config, "denyinterfaces") or "").split(","))
        vlans = sorted(n.vlan for key, n in self.networks.items() if key not in denied)
        if len(vlans) < 2:
            self._service_skip("mdns_reflector", "fewer than two modeled networks take part in reflection")
            return None
        return {"router": self.router, "vlans": vlans}

    def _nat_reflection(self) -> list[dict[str, Any]]:
        system = self.root.find("system")
        default = "disable" if _flag(system, "disablenatreflection") else \
            "purenat" if _flag(system, "enablenatreflectionpurenat") else "enable"
        reflections, listeners = [], set()
        for index, rule in enumerate(self.root.findall("./nat/rule")):
            label = f"port forward #{index + 1} {_text(rule, 'descr') or ''!r}"
            if _flag(rule, "disabled") or (_text(rule, "natreflection") or default) == "disable":
                continue
            if _text(rule, "interface") in self.networks:
                self._service_skip("nat_reflection", f"{label}: forwards on an internal interface")
                continue
            protocols = classify_protocol(_text(rule, "protocol"))
            external = to_int(_text(rule.find("destination"), "port"))
            internal = to_int(_text(rule, "local-port"))
            target = _text(rule, "target") or ""
            target = self.aliases.get(target, ("", target))[1]
            host = next((h for h in self.hosts if str(h.interface.ip) == target), None)
            if not isinstance(protocols, list) or not set(protocols) <= {"tcp", "udp"}:
                self._service_skip("nat_reflection", f"{label}: protocol {_text(rule, 'protocol')!r} is not TCP or UDP")
            elif external is None or internal is None:
                self._service_skip("nat_reflection", f"{label}: port ranges and port aliases are not modeled")
            elif host is None:
                self._service_skip("nat_reflection", f"{label}: target {target!r} is not a modeled host")
            else:
                for protocol in protocols:
                    if not any(s["protocol"] == protocol and s["port"] == internal for s in host.services):
                        self._service_skip("nat_reflection", f"{label}: {host.node} declares no {protocol}/{internal} service; "
                                                             "add it to the deployment manifest")
                    elif (protocol, external) in listeners:
                        self._service_skip("nat_reflection", f"{label}: duplicate listener {protocol}/{external}")
                    else:
                        listeners.add((protocol, external))
                        reflections.append({"router": self.router, "protocol": protocol, "external_port": external,
                                            "backend": host.node, "backend_port": internal,
                                            "source_vlans": sorted(self.by_vlan)})
        return reflections

    # Assembly ----------------------------------------------------------------

    def run(self, source: str) -> tuple[ConfigBundle, ImportReport]:
        self.report.source_directory = source
        self.report.firewall_model = "pf"
        self.map_interfaces()
        self.build_topology()
        self.map_hosts()
        policy = self.compile_policy(self._rules(), "deny")
        services = self.map_protocol_services()
        name = self.deployment.get("name") or f"pfsense-import-{self.router}"
        return self.assemble(name, policy, services)


def import_pfsense(source: str | Path, deployment: dict[str, Any] | None = None) -> tuple[ConfigBundle, ImportReport]:
    """Map a pfSense ``config.xml`` (or a directory holding it) to a Netfish bundle and its import report."""
    root, leases, counts = load_export(source)
    bundle, report = PfSenseImporter(root, deployment, leases).run(str(source))
    report.files = counts
    return bundle, report
