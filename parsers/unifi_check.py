"""Check a real UniFi export against what the parser reads: python3 -m parsers check-unifi DIR.

The ``unifi`` parser was written from the API data model. This command reads
a collected export and reports, per file, which fields the parser relies on
are absent from every row and which enumerated values it does not recognize.
It is the first thing to run on an export from a controller the parser has
not seen; an empty report means the field names line up, not that the mapped
policy is right. Exit code 0 means no findings, 1 findings, 2 unusable input.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from .common import PROTOCOLS, UNMODELED_PROTOCOLS, ParseError
from .unifi import AP_TYPES, EGRESS_RULESETS, GATEWAY_TYPES, INGRESS_RULESETS, SWITCH_TYPES, device_role, load_export

KNOWN_PROTOCOLS = frozenset(PROTOCOLS) | UNMODELED_PROTOCOLS
# file -> fields the parser reads; a trailing "?" marks fields that only some rows carry.
FIELDS = {
    "networkconf": ["_id", "name", "purpose", "ip_subnet?", "vlan?", "vlan_enabled?", "enabled?",
                    "network_isolation_enabled?"],
    "device": ["mac", "type", "name?", "is_access_point?", "uplink?", "port_table?", "port_overrides?"],
    "portconf": ["_id", "name", "forward", "native_networkconf_id?", "tagged_vlan_mgmt?", "excluded_networkconf_ids?"],
    "sta": ["mac", "ip?", "network_id?", "is_wired?", "sw_mac?", "sw_port?", "ap_mac?",
            "last_uplink_mac?", "last_uplink_remote_port?"],
    "user": ["mac", "name?", "fixed_ip?", "use_fixedip?", "network_id?"],
    "firewallrule": ["ruleset", "rule_index", "action", "protocol", "enabled", "src_networkconf_id?",
                     "src_networkconf_type?", "src_address?", "dst_networkconf_id?", "dst_networkconf_type?",
                     "dst_address?", "dst_port?", "src_firewallgroup_ids?", "dst_firewallgroup_ids?", "state_new?"],
    "firewallgroup": ["_id", "name", "group_type", "group_members"],
    "firewall_zone": ["_id", "name", "network_ids"],
    "firewall_policy": ["name", "index", "action", "enabled", "protocol", "source", "destination",
                        "connection_state_type?", "ip_version?", "schedule?"],
}
# file -> field -> recognized values (compared case-insensitively)
ENUMS = {
    "networkconf": {"purpose": {"corporate", "guest", "wan", "vlan-only", "remote-user-vpn", "site-vpn", "vpn-client"}},
    "device": {"type": GATEWAY_TYPES | SWITCH_TYPES | AP_TYPES},
    "portconf": {"forward": {"all", "native", "customize", "disabled"},
                 "tagged_vlan_mgmt": {"auto", "custom", "block_all"}},
    "firewallrule": {"ruleset": set(INGRESS_RULESETS) | EGRESS_RULESETS | {"LAN_LOCAL", "GUEST_LOCAL", "WAN_IN", "WAN_OUT",
                                                                           "WAN_LOCAL", "LANv6_IN", "LANv6_OUT",
                                                                           "LANv6_LOCAL", "WANv6_IN", "WANv6_OUT",
                                                                           "WANv6_LOCAL", "GUESTv6_IN", "GUESTv6_OUT",
                                                                           "GUESTv6_LOCAL"},
                     "action": {"accept", "drop", "reject"}, "protocol": KNOWN_PROTOCOLS,
                     "src_networkconf_type": {"NETv4", "ADDRv4"}, "dst_networkconf_type": {"NETv4", "ADDRv4"}},
    "firewallgroup": {"group_type": {"address-group", "port-group", "ipv6-address-group"}},
    "firewall_policy": {"action": {"allow", "block", "reject"}, "protocol": KNOWN_PROTOCOLS,
                        "connection_state_type": {"all", "respond_only", "custom"},
                        "ip_version": {"both", "ipv4", "ipv6"}},
}
NESTED_ENUMS = {"matching_target": {"any", "network", "ip"}, "port_matching_type": {"any", "specific", "object"}}


def check_export(directory: str | Path) -> dict[str, Any]:
    export, counts = load_export(directory)
    files, findings = {}, []
    for name, fields in FIELDS.items():
        rows = export[name]
        entry: dict[str, Any] = {"rows": len(rows), "present": name in counts}
        if rows:
            keys = set().union(*(row.keys() for row in rows))
            missing = [f for f in fields if not f.endswith("?") and f not in keys]
            never = [f[:-1] for f in fields if f.endswith("?") and f[:-1] not in keys]
            unknown: dict[str, list[str]] = {}
            for field, allowed in ENUMS.get(name, {}).items():
                allowed = {str(v).lower() for v in allowed}
                seen = sorted({str(row[field]) for row in rows if row.get(field) not in (None, "")
                               and str(row[field]).lower() not in allowed})
                if seen:
                    unknown[field] = seen
            if name == "firewall_policy":
                for side in ("source", "destination"):
                    for field, allowed in NESTED_ENUMS.items():
                        seen = sorted({str(row[side][field]) for row in rows if isinstance(row.get(side), dict)
                                       and row[side].get(field) not in (None, "")
                                       and str(row[side][field]).lower() not in allowed})
                        if seen:
                            unknown[f"{side}.{field}"] = seen
                    if not any(isinstance(row.get(side), dict) and "zone_id" in row[side] for row in rows):
                        missing.append(f"{side}.zone_id")
            entry.update(required_missing=missing, optional_never_seen=never, unrecognized_values=unknown,
                         fields_seen=sorted(keys))
            findings += [f"{name}.json: required field {f!r} is absent from every row" for f in missing]
            findings += [f"{name}.json: {field} has values the parser does not recognize: {', '.join(values)}"
                         for field, values in unknown.items()]
        files[name] = entry
    notes = []
    gateways = [row for row in export["device"] if device_role(row) == "gateway"]
    if len(gateways) != 1:
        notes.append(f"{len(gateways)} gateway devices found; the import needs exactly one adopted gateway, so only the "
                     "network and firewall fields can be checked from this export")
    if not export["sta"] and not export["user"]:
        notes.append("no clients found; the import needs at least one client with an IPv4 address")
    return {"format_version": 1, "source_directory": str(directory), "files": files, "findings": findings, "notes": notes}


def main(argv=None, prog: str = "parsers check-unifi") -> int:
    parser = argparse.ArgumentParser(prog=prog, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("export_directory", type=Path)
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    args = parser.parse_args(argv)
    try:
        report = check_export(args.export_directory)
    except (ParseError, ValueError, OSError) as exc:
        print(f"{prog}: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for name, entry in report["files"].items():
            state = f"{entry['rows']} rows" if entry["present"] else "file absent"
            never = entry.get("optional_never_seen") or []
            print(f"{name + '.json':22} {state}" + (f"; optional fields never seen: {', '.join(never)}" if never else ""))
        for line in report["findings"]:
            print(f"FINDING: {line}")
        for line in report["notes"]:
            print(f"note: {line}")
        print(f"{len(report['findings'])} findings")
    return 1 if report["findings"] else 0
