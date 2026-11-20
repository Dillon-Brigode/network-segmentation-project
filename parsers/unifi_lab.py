"""Read UniFi zone policy for IPv4 TCP connections between declared lab endpoints."""

from collections import defaultdict
from ipaddress import IPv4Address, ip_network
import re

from .common import ParseError, classify_protocol, to_int
from .unifi import UnifiImporter


RULE_FIELDS = frozenset({
    "_id", "action", "connection_state_type", "connection_states", "create_allow_respond", "description",
    "destination", "enabled", "hits", "icmp_typename", "icmp_v6_typename", "index", "ip_version", "last_hit",
    "logging", "match_ip_sec", "match_ip_sec_type", "match_opposite_protocol", "name", "origin_id",
    "origin_type", "predefined", "protocol", "report_flow", "report_flow_supported", "schedule", "source",
})
SELECTOR_FIELDS = frozenset({
    "client_macs", "ips", "match_mac", "match_opposite_ips", "match_opposite_networks", "match_opposite_ports",
    "matching_target", "matching_target_type", "network_ids", "port", "port_group_id", "port_group_ids",
    "port_matching_type", "zone_id",
})
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.IGNORECASE)
ACTIONS = {"ALLOW": "allow", "BLOCK": "deny", "REJECT": "deny"}


def _all(*matches: bool | str) -> bool | str:
    """A definite mismatch rules out a policy even if other fields are unknown."""
    if any(match is False for match in matches):
        return False
    return next((match for match in matches if isinstance(match, str)), True)


def _origin(row: dict) -> str:
    return f"firewall_policy #{row.get('index')} {row.get('name')!r}"


def _result(action: str, origin: str | None, reason: str) -> dict:
    return {"action": action, "origin": origin, "reason": reason}


def _traffic(row: dict) -> bool | str:
    """Match the parts of a NEW IPv4 TCP connection shared by all lab paths."""
    enabled = row.get("enabled", True)
    version = str(row.get("ip_version", "BOTH")).upper()
    state = str(row.get("connection_state_type", "ALL")).upper()
    states = row.get("connection_states")
    protocols = classify_protocol(row.get("protocol", "all"))
    if enabled is False or version == "IPV6" or state == "RESPOND_ONLY":
        return False
    if row.keys() - RULE_FIELDS:
        return "Unrecognized policy fields"
    if (state == "CUSTOM" and isinstance(states, list) and states
            and all(value in ("NEW", "ESTABLISHED", "RELATED", "INVALID", "UNTRACKED") for value in states)):
        if "NEW" not in states:
            return False
        connection_matches = True
    else:
        connection_matches = True if state == "ALL" else "Unsupported connection state selector"
    if row.get("match_opposite_protocol"):
        protocol_matches = "Negated protocol selector"
    elif protocols is None:
        protocol_matches = "Unsupported protocol"
    else:
        protocol_matches = protocols != "out_of_scope" and ("tcp" in protocols or "any" in protocols)
    schedule = row.get("schedule") or {}
    always = isinstance(schedule, dict) and schedule.get("mode", "ALWAYS") == "ALWAYS"
    return _all(
        True if enabled is True else "Unsupported enabled flag",
        True if version in ("IPV4", "BOTH") else "Unsupported IP version",
        connection_matches,
        protocol_matches,
        True if always else "Scheduled policy",
        True if not row.get("match_ip_sec") else "IPsec selector",
    )


class LabPolicy:
    """Keep UniFi rule order when evaluating test identities absent from the export.

    The whole-site importer models its topology and installed hosts separately.
    This evaluator shares its network and port mapping and handles new test
    identities explicitly, including uncertainty from unsupported classifiers.
    """

    def __init__(self, export: dict):
        if not export["firewall_zone"] or not export["firewall_policy"]:
            raise ParseError("The VLAN lab needs a populated zone-based UniFi firewall export")
        self.importer = UnifiImporter(export)
        self.importer.map_networks()
        self.networks = self.importer.by_vlan
        self.report = self.importer.report
        self.report.firewall_model = "zone_based"
        self.zones = set()
        self.network_zones = defaultdict(set)
        for row in export["firewall_zone"]:
            if isinstance(row.get("_id"), str):
                self.zones.add(row["_id"])
                for network_id in row.get("network_ids", []) or []:
                    self.network_zones[network_id].add(row["_id"])
        self.policies = defaultdict(list)
        for row in export["firewall_policy"]:
            traffic = _traffic(row)
            if traffic is not False:
                self.policies[to_int(row.get("index"))].append((row, traffic))
        self.ordered_indices = sorted(index for index in self.policies if index is not None)

    def _endpoint(self, vlan, ip, mac):
        if type(vlan) is not int or vlan not in self.networks:
            raise ValueError(f"Unknown lab VLAN {vlan!r}")
        network = self.networks[vlan]
        address = IPv4Address(ip)
        if address not in network.subnet or address in (
            network.gateway.ip, network.subnet.network_address, network.subnet.broadcast_address,
        ):
            raise ValueError(f"Use a test host address in VLAN {vlan}'s imported subnet")
        if mac is not None and (not isinstance(mac, str) or not MAC.fullmatch(mac)):
            raise ValueError("Use a colon-separated Ethernet MAC address")
        return network, address, mac.lower() if mac is not None else None

    def _target(self, side, endpoint) -> bool | str:
        """Match address selectors and device selectors for one scoped identity."""
        network, address, mac = endpoint
        if side.get("match_mac") or any(side.get(key) for key in ("match_opposite_ips", "match_opposite_networks")):
            return "Unsupported addressing qualifier"
        target = str(side.get("matching_target", "ANY")).upper()
        if target == "ANY":
            return True
        if target == "NETWORK":
            network_ids = side.get("network_ids")
            if (side.get("matching_target_type") not in (None, "SPECIFIC")
                    or not isinstance(network_ids, list) or not network_ids
                    or any(not isinstance(value, str) for value in network_ids)):
                return "Missing or unsupported network members"
            return network.id in network_ids
        if target == "IP":
            ips = side.get("ips")
            if side.get("matching_target_type") not in (None, "SPECIFIC") or not isinstance(ips, list) or not ips:
                return "Unsupported address selector"
            try:
                addresses = [ip_network(value, strict=False) for value in ips if isinstance(value, str)]
            except ValueError:
                return "Unrecognized address or subnet"
            if len(addresses) != len(ips):
                return "Unsupported address selector"
            return any(address in candidate for candidate in addresses)
        if target == "CLIENT":
            clients = side.get("client_macs")
            if (mac is None or side.get("matching_target_type") not in (None, "SPECIFIC")
                    or not isinstance(clients, list) or not clients
                    or any(not isinstance(value, str) or not MAC.fullmatch(value) for value in clients)):
                return "Client selector requires explicit Ethernet identities"
            return mac in (value.lower() for value in clients)
        return f"Unsupported {target} selector"

    def _destination_port(self, side, port) -> bool | str:
        if side.get("match_opposite_ports"):
            return "Negated destination port selector"
        kind = side.get("port_matching_type", "ANY")
        if kind == "ANY":
            return True
        if kind == "SPECIFIC":
            value = side.get("port")
        elif kind == "OBJECT":
            ids = side.get("port_group_ids")
            if ids is None and isinstance(side.get("port_group_id"), str):
                ids = [side["port_group_id"]]
            if not isinstance(ids, list) or not ids or any(not isinstance(value, str) for value in ids):
                return "Missing destination port group"
            members = []
            for group_id in ids:
                group = self.importer.groups.get(group_id, {})
                members_value = group.get("group_members")
                if group.get("group_type") != "port-group" or not isinstance(members_value, list) or not members_value:
                    return "Unresolved destination port group"
                members.extend(str(member) for member in members_value)
            value = ",".join(members)
        else:
            return "Unsupported destination port selector"
        ports = self.importer._ports(str(value), "destination port") if type(value) in (str, int) else None
        if not isinstance(ports, list):
            return "Invalid or unsupported destination port set"
        return port in ports

    def _selector(self, side, endpoint, port=None) -> bool | str:
        if not isinstance(side, dict):
            return "Missing endpoint selector"
        zone = side.get("zone_id")
        if not isinstance(zone, str) or zone not in self.zones:
            return "Unrecognized policy zone"
        if zone not in self.network_zones[endpoint[0].id]:
            return False
        if side.keys() - SELECTOR_FIELDS:
            return "Unrecognized endpoint selector fields"
        port_match = True
        if port is not None:
            port_match = self._destination_port(side, port)
        elif side.get("port_matching_type", "ANY") != "ANY" or side.get("match_opposite_ports"):
            port_match = "Probe source ports are assigned by the operating system"
        return _all(self._target(side, endpoint), port_match)

    def _match(self, row, traffic, source, destination, port) -> bool | str:
        return _all(
            traffic,
            self._selector(row.get("source"), source),
            self._selector(row.get("destination"), destination, port),
        )

    def decide(self, source_vlan: int, source_ip: str, destination_vlan: int, destination_ip: str,
               port: int, *, source_mac: str | None = None, destination_mac: str | None = None) -> dict:
        """Return a decision and evidence for one directed lab TCP path."""
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("Use a valid TCP destination port")
        source = self._endpoint(source_vlan, source_ip, source_mac)
        destination = self._endpoint(destination_vlan, destination_ip, destination_mac)
        if source_vlan == destination_vlan:
            return _result("unknown", None, "Same-VLAN traffic is outside gateway forwarding scope")
        if any(len(self.network_zones[endpoint[0].id]) != 1 for endpoint in (source, destination)):
            return _result("unknown", None, "A lab VLAN lacks an unambiguous firewall zone")
        for row, traffic in self.policies.get(None, ()):
            if self._match(row, traffic, source, destination, port) is not False:
                return _result("unknown", _origin(row), "A potentially matching policy has no valid order")
        for index in self.ordered_indices:
            decisions = []
            for row, traffic in self.policies[index]:
                matched = self._match(row, traffic, source, destination, port)
                if matched is False:
                    continue
                if isinstance(matched, str):
                    return _result("unknown", _origin(row), matched)
                action = ACTIONS.get(str(row.get("action", "")).upper())
                if action is None:
                    return _result("unknown", _origin(row), "Unsupported policy action")
                decisions.append((action, row))
            if decisions:
                action, row = decisions[0]
                if any(other != action for other, _ in decisions[1:]):
                    return _result("unknown", _origin(row), f"Conflicting matching policies at index {index}")
                return _result(action, _origin(row), "First matching policy")
        return _result("deny", None, "Zone-based default after all applicable policies")
