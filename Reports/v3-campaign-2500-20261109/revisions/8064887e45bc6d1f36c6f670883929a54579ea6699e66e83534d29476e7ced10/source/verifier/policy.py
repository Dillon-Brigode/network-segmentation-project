"""Evaluate the lab's IPv4 forwarding policy for one NEW connection.

This mirrors the compiler in ``examples/mutation-setup-test/network_policy.py``:
named-host rules precede VLAN rules, both use first-match order, and the
inter-VLAN default applies last. Traffic that enters and leaves the router on
the same VLAN interface never reaches the policy chain, and a configuration
without the opt-in key enforces nothing. Both cases are therefore ``allow``.
"""
from __future__ import annotations

from typing import Any, Mapping


def rule_ports(rule: Mapping[str, Any]) -> list[int] | None:
    """Destination ports a rule restricts, or None when it matches every port."""
    if "port" in rule:
        return [rule["port"]]
    ports = rule.get("ports")
    return list(ports) if isinstance(ports, list) else None


def rule_matches(rule: Mapping[str, Any], protocol: str, port: int) -> bool:
    declared = rule.get("protocol", "any")
    if declared != "any" and declared != protocol:
        return False
    ports = rule_ports(rule)
    return ports is None or port in ports


def decide(policy: Mapping[str, Any], *, source_ip: str, destination_ip: str, in_vlan: int,
           out_vlan: int, port: int, protocol: str = "tcp",
           hosts: Mapping[str, str] | None = None) -> str:
    """Return ``allow`` or ``deny`` for a connection forwarded by the router.

    ``hosts`` maps configured host names to their IPv4 addresses so that
    named-host rules can be evaluated for actual endpoint identities. Dedicated
    observer addresses are never configured hosts, so no host rule matches them.
    """
    if in_vlan == out_vlan or "inter_vlan_default_action" not in policy:
        return "allow"
    addresses = hosts or {}
    for rule in policy.get("policies", []):
        source = addresses.get(rule.get("source"))
        destination = addresses.get(rule.get("destination"))
        if source is None or destination is None:
            continue
        if source == source_ip and destination == destination_ip and rule_matches(rule, protocol, port):
            return rule["action"]
    for rule in policy.get("vlan_policies", []):
        if (rule.get("source_vlan"), rule.get("destination_vlan")) != (in_vlan, out_vlan):
            continue
        if rule_matches(rule, protocol, port):
            return rule["action"]
    return policy["inter_vlan_default_action"]
