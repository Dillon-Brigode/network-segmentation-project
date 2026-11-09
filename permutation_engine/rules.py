from __future__ import annotations

import copy
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface
from typing import Callable, Iterable

from .model import SemanticModel
from .mutation import MutationDraft


RuleGenerator = Callable[[SemanticModel], Iterable[MutationDraft]]


@dataclass(frozen=True)
class RuleDefinition:
    name: str
    category: str
    summary: str
    generator: RuleGenerator


def _replace(file: str, path: str, expect, value) -> dict:
    return {
        "file": file,
        "op": "replace",
        "path": path,
        "expect": copy.deepcopy(expect),
        "value": copy.deepcopy(value),
    }


def _remove(file: str, path: str, expect) -> dict:
    return {
        "file": file,
        "op": "remove",
        "path": path,
        "expect": copy.deepcopy(expect),
    }


def _parse_gateway(route: object) -> tuple[list[str], IPv4Address] | None:
    if not isinstance(route, str):
        return None
    parts = route.split()
    if len(parts) < 2 or parts[0] != "via":
        return None
    try:
        return parts, IPv4Address(parts[1])
    except ValueError:
        return None


def _known_ipv4_addresses(model: SemanticModel) -> set[IPv4Address]:
    addresses: set[IPv4Address] = set()
    for host in model.hosts:
        interface = model.host_interface(host)
        if interface is not None:
            addresses.add(interface.ip)
    for ref in model.router_vlans:
        try:
            addresses.add(IPv4Interface(ref.ip).ip)
        except ValueError:
            pass
    return addresses


def _first_unused(interface: IPv4Interface, used: set[IPv4Address]) -> IPv4Address | None:
    for candidate in interface.network.hosts():
        if candidate != interface.ip and candidate not in used:
            return candidate
    return None


def access_vlan_reassign(model: SemanticModel) -> Iterable[MutationDraft]:
    candidates = sorted(model.vlans)
    for ref in model.access_ports:
        for vlan in candidates:
            if vlan == ref.vlan:
                continue
            path = f"{ref.path}/vlan"
            yield MutationDraft(
                "ACCESS_VLAN_REASSIGN",
                "layer2",
                f"change {ref.switch_name} access port for {ref.peer_name} from vlan {ref.vlan} to vlan {vlan}",
                [_replace("links.json", path, ref.vlan, vlan)],
                {
                    "switch": ref.switch_name,
                    "peer": ref.peer_name,
                    "from_vlan": ref.vlan,
                    "to_vlan": vlan,
                },
            )


def trunk_vlan_remove(model: SemanticModel) -> Iterable[MutationDraft]:
    for ref in model.trunks:
        if len(ref.allowed_vlans) <= 1:
            continue
        old = list(ref.allowed_vlans)
        for vlan in ref.allowed_vlans:
            new = [value for value in old if value != vlan]
            yield MutationDraft(
                "TRUNK_VLAN_REMOVE",
                "layer2",
                f"remove vlan {vlan} from trunk {ref.switch_name} to {ref.peer_name}",
                [
                    _replace(
                        "links.json",
                        f"{ref.path}/allowed_vlans",
                        old,
                        new,
                    )
                ],
                {"switch": ref.switch_name, "peer": ref.peer_name, "vlan": vlan},
            )


def trunk_vlan_add(model: SemanticModel) -> Iterable[MutationDraft]:
    candidates = sorted(model.vlans)
    for ref in model.trunks:
        old = list(ref.allowed_vlans)
        for vlan in candidates:
            if vlan in ref.allowed_vlans:
                continue
            new = old + [vlan]
            yield MutationDraft(
                "TRUNK_VLAN_ADD",
                "layer2",
                f"add vlan {vlan} to trunk {ref.switch_name} to {ref.peer_name}",
                [
                    _replace(
                        "links.json",
                        f"{ref.path}/allowed_vlans",
                        old,
                        new,
                    )
                ],
                {"switch": ref.switch_name, "peer": ref.peer_name, "vlan": vlan},
            )


def trunk_vlan_replace(model: SemanticModel) -> Iterable[MutationDraft]:
    candidates = sorted(model.vlans)
    for ref in model.trunks:
        old = list(ref.allowed_vlans)
        missing = [vlan for vlan in candidates if vlan not in ref.allowed_vlans]
        for removed in ref.allowed_vlans:
            for added in missing:
                new = [added if value == removed else value for value in old]
                if len(set(new)) != len(new):
                    continue
                yield MutationDraft(
                    "TRUNK_VLAN_REPLACE",
                    "layer2",
                    f"replace vlan {removed} with vlan {added} on trunk {ref.switch_name} to {ref.peer_name}",
                    [
                        _replace(
                            "links.json",
                            f"{ref.path}/allowed_vlans",
                            old,
                            new,
                        )
                    ],
                    {
                        "switch": ref.switch_name,
                        "peer": ref.peer_name,
                        "removed_vlan": removed,
                        "added_vlan": added,
                    },
                )


def trunk_to_access(model: SemanticModel) -> Iterable[MutationDraft]:
    for ref in model.trunks:
        old = {
            "mode": "trunk",
            "allowed_vlans": list(ref.allowed_vlans),
        }
        actual = model.bundle.links["links"][ref.link_index][
            f"{ref.switch_endpoint}_switch_port"
        ]
        old = copy.deepcopy(actual)
        for vlan in ref.allowed_vlans:
            new = {"mode": "access", "vlan": vlan}
            yield MutationDraft(
                "TRUNK_TO_ACCESS",
                "layer2",
                f"change trunk {ref.switch_name} to {ref.peer_name} into an access port on vlan {vlan}",
                [_replace("links.json", ref.path, old, new)],
                {"switch": ref.switch_name, "peer": ref.peer_name, "vlan": vlan},
            )


def host_gateway_wrong(model: SemanticModel) -> Iterable[MutationDraft]:
    used = _known_ipv4_addresses(model)
    for host in model.hosts:
        node = model.node_by_name[host]
        interface = model.host_interface(host)
        parsed = _parse_gateway(node.get("default_route"))
        if interface is None or parsed is None:
            continue
        route_parts, current_gateway = parsed
        candidates = sorted(
            address
            for address in used
            if address in interface.network
            and address not in (interface.ip, current_gateway)
        )
        unused = _first_unused(interface, used | {current_gateway})
        if unused is not None and unused not in candidates:
            candidates.append(unused)
        node_index = model.node_index_by_name[host]
        for candidate in candidates:
            new_parts = list(route_parts)
            new_parts[1] = str(candidate)
            new_route = " ".join(new_parts)
            yield MutationDraft(
                "HOST_GATEWAY_WRONG",
                "layer3",
                f"change {host} default gateway from {current_gateway} to {candidate}",
                [
                    _replace(
                        "network.json",
                        f"/nodes/{node_index}/default_route",
                        node["default_route"],
                        new_route,
                    )
                ],
                {
                    "host": host,
                    "from_gateway": str(current_gateway),
                    "to_gateway": str(candidate),
                },
            )


def host_prefix_change(model: SemanticModel) -> Iterable[MutationDraft]:
    for host in model.hosts:
        node = model.node_by_name[host]
        interface = model.host_interface(host)
        parsed = _parse_gateway(node.get("default_route"))
        if interface is None or parsed is None:
            continue
        _, gateway = parsed
        node_index = model.node_index_by_name[host]
        for prefix in (interface.network.prefixlen - 1, interface.network.prefixlen + 1):
            if not 1 <= prefix <= 30:
                continue
            new_interface = IPv4Interface(f"{interface.ip}/{prefix}")
            if gateway not in new_interface.network:
                continue
            yield MutationDraft(
                "HOST_PREFIX_CHANGE",
                "layer3",
                f"change {host} prefix length from /{interface.network.prefixlen} to /{prefix}",
                [
                    _replace(
                        "network.json",
                        f"/nodes/{node_index}/ip",
                        node["ip"],
                        str(new_interface),
                    )
                ],
                {
                    "host": host,
                    "from_prefix": interface.network.prefixlen,
                    "to_prefix": prefix,
                },
            )


def router_gateway_change(model: SemanticModel) -> Iterable[MutationDraft]:
    used = _known_ipv4_addresses(model)
    for ref in model.router_vlans:
        try:
            interface = IPv4Interface(ref.ip)
        except ValueError:
            continue
        candidate = _first_unused(interface, used)
        if candidate is None:
            continue
        new_interface = IPv4Interface(f"{candidate}/{interface.network.prefixlen}")
        yield MutationDraft(
            "ROUTER_GATEWAY_CHANGE",
            "layer3",
            f"change {ref.router_name} vlan {ref.vlan} address from {interface.ip} to {candidate}",
            [
                _replace(
                    "links.json",
                    f"{ref.path}/ip",
                    ref.ip,
                    str(new_interface),
                )
            ],
            {
                "router": ref.router_name,
                "vlan": ref.vlan,
                "from_address": str(interface.ip),
                "to_address": str(candidate),
            },
        )


def router_prefix_change(model: SemanticModel) -> Iterable[MutationDraft]:
    for ref in model.router_vlans:
        try:
            interface = IPv4Interface(ref.ip)
        except ValueError:
            continue
        for prefix in (interface.network.prefixlen - 1, interface.network.prefixlen + 1):
            if not 1 <= prefix <= 30:
                continue
            new_interface = IPv4Interface(f"{interface.ip}/{prefix}")
            yield MutationDraft(
                "ROUTER_PREFIX_CHANGE",
                "layer3",
                f"change {ref.router_name} vlan {ref.vlan} prefix length from /{interface.network.prefixlen} to /{prefix}",
                [
                    _replace(
                        "links.json",
                        f"{ref.path}/ip",
                        ref.ip,
                        str(new_interface),
                    )
                ],
                {
                    "router": ref.router_name,
                    "vlan": ref.vlan,
                    "from_prefix": interface.network.prefixlen,
                    "to_prefix": prefix,
                },
            )


def _policy_enabled(model: SemanticModel) -> bool:
    return "inter_vlan_default_action" in model.bundle.policy


def policy_action_flip(model: SemanticModel) -> Iterable[MutationDraft]:
    if not _policy_enabled(model):
        return
    for collection in ("policies", "vlan_policies"):
        for index, rule in enumerate(model.bundle.policy.get(collection, [])):
            action = rule.get("action")
            if action not in ("allow", "deny"):
                continue
            value = "deny" if action == "allow" else "allow"
            yield MutationDraft(
                "POLICY_ACTION_FLIP",
                "firewall",
                f"change {collection}[{index}] action from {action} to {value}",
                [
                    _replace(
                        "policies.json",
                        f"/{collection}/{index}/action",
                        action,
                        value,
                    )
                ],
                {"collection": collection, "index": index},
            )


def default_action_flip(model: SemanticModel) -> Iterable[MutationDraft]:
    if not _policy_enabled(model):
        return
    action = model.bundle.policy.get("inter_vlan_default_action")
    if action not in ("allow", "deny"):
        return
    value = "deny" if action == "allow" else "allow"
    yield MutationDraft(
        "DEFAULT_ACTION_FLIP",
        "firewall",
        f"change inter-vlan default action from {action} to {value}",
        [
            _replace(
                "policies.json",
                "/inter_vlan_default_action",
                action,
                value,
            )
        ],
    )


def policy_delete(model: SemanticModel) -> Iterable[MutationDraft]:
    if not _policy_enabled(model):
        return
    for collection in ("policies", "vlan_policies"):
        for index, rule in enumerate(model.bundle.policy.get(collection, [])):
            yield MutationDraft(
                "POLICY_DELETE",
                "firewall",
                f"delete {collection}[{index}]",
                [_remove("policies.json", f"/{collection}/{index}", rule)],
                {"collection": collection, "index": index},
            )


def policy_direction_reverse(model: SemanticModel) -> Iterable[MutationDraft]:
    if not _policy_enabled(model):
        return
    for index, rule in enumerate(model.bundle.policy.get("policies", [])):
        source = rule.get("source")
        destination = rule.get("destination")
        if not isinstance(source, str) or not isinstance(destination, str):
            continue
        if source == destination:
            continue
        yield MutationDraft(
            "POLICY_DIRECTION_REVERSE",
            "firewall",
            f"reverse host policy direction from {source}->{destination} to {destination}->{source}",
            [
                _replace("policies.json", f"/policies/{index}/source", source, destination),
                _replace(
                    "policies.json",
                    f"/policies/{index}/destination",
                    destination,
                    source,
                ),
            ],
            {"collection": "policies", "index": index},
        )
    for index, rule in enumerate(model.bundle.policy.get("vlan_policies", [])):
        source = rule.get("source_vlan")
        destination = rule.get("destination_vlan")
        if not isinstance(source, int) or not isinstance(destination, int):
            continue
        if source == destination:
            continue
        yield MutationDraft(
            "POLICY_DIRECTION_REVERSE",
            "firewall",
            f"reverse vlan policy direction from {source}->{destination} to {destination}->{source}",
            [
                _replace(
                    "policies.json",
                    f"/vlan_policies/{index}/source_vlan",
                    source,
                    destination,
                ),
                _replace(
                    "policies.json",
                    f"/vlan_policies/{index}/destination_vlan",
                    destination,
                    source,
                ),
            ],
            {"collection": "vlan_policies", "index": index},
        )


def policy_host_endpoint_replace(model: SemanticModel) -> Iterable[MutationDraft]:
    if not _policy_enabled(model):
        return
    for index, rule in enumerate(model.bundle.policy.get("policies", [])):
        source = rule.get("source")
        destination = rule.get("destination")
        if source not in model.node_by_name or destination not in model.node_by_name:
            continue
        for field, current, other in (
            ("source", source, destination),
            ("destination", destination, source),
        ):
            for candidate in model.candidate_hosts_for_peer(current):
                if candidate == other:
                    continue
                yield MutationDraft(
                    "POLICY_HOST_ENDPOINT_REPLACE",
                    "firewall",
                    f"change host policy {field} from {current} to {candidate}",
                    [
                        _replace(
                            "policies.json",
                            f"/policies/{index}/{field}",
                            current,
                            candidate,
                        )
                    ],
                    {
                        "collection": "policies",
                        "index": index,
                        "field": field,
                        "from": current,
                        "to": candidate,
                    },
                )


def policy_vlan_endpoint_replace(model: SemanticModel) -> Iterable[MutationDraft]:
    if not _policy_enabled(model):
        return
    routed = sorted(model.routed_vlans)
    for index, rule in enumerate(model.bundle.policy.get("vlan_policies", [])):
        source = rule.get("source_vlan")
        destination = rule.get("destination_vlan")
        if not isinstance(source, int) or not isinstance(destination, int):
            continue
        for field, current, other in (
            ("source_vlan", source, destination),
            ("destination_vlan", destination, source),
        ):
            for candidate in routed:
                if candidate in (current, other):
                    continue
                yield MutationDraft(
                    "POLICY_VLAN_ENDPOINT_REPLACE",
                    "firewall",
                    f"change vlan policy {field} from {current} to {candidate}",
                    [
                        _replace(
                            "policies.json",
                            f"/vlan_policies/{index}/{field}",
                            current,
                            candidate,
                        )
                    ],
                    {
                        "collection": "vlan_policies",
                        "index": index,
                        "field": field,
                        "from": current,
                        "to": candidate,
                    },
                )


def policy_protocol_swap(model: SemanticModel) -> Iterable[MutationDraft]:
    if not _policy_enabled(model):
        return
    protocols = ("any", "tcp", "udp", "icmp")
    for collection in ("policies", "vlan_policies"):
        for index, rule in enumerate(model.bundle.policy.get(collection, [])):
            current = rule.get("protocol", "any")
            has_ports = "port" in rule or "ports" in rule
            candidates = ("tcp", "udp") if has_ports else protocols
            for candidate in candidates:
                if candidate == current:
                    continue
                path = f"/{collection}/{index}/protocol"
                if "protocol" in rule:
                    operation = _replace(
                        "policies.json", path, rule["protocol"], candidate
                    )
                else:
                    operation = {
                        "file": "policies.json",
                        "op": "add",
                        "path": path,
                        "value": candidate,
                    }
                yield MutationDraft(
                    "POLICY_PROTOCOL_SWAP",
                    "firewall",
                    f"change {collection}[{index}] protocol from {current} to {candidate}",
                    [operation],
                    {"collection": collection, "index": index},
                )


def _service_port_candidates(
    model: SemanticModel,
    collection: str,
    rule: dict,
    protocol: str,
) -> list[int]:
    if collection == "policies":
        destination = rule.get("destination")
        return sorted(model.services_by_host.get(destination, {}).get(protocol, set()))
    destination = rule.get("destination_vlan")
    return sorted(model.services_by_vlan.get(destination, {}).get(protocol, set()))


def policy_port_replace(model: SemanticModel) -> Iterable[MutationDraft]:
    if not _policy_enabled(model):
        return
    for collection in ("policies", "vlan_policies"):
        for index, rule in enumerate(model.bundle.policy.get(collection, [])):
            protocol = rule.get("protocol", "any")
            if protocol not in ("tcp", "udp") or "port" not in rule:
                continue
            current = rule["port"]
            for candidate in _service_port_candidates(model, collection, rule, protocol):
                if candidate == current:
                    continue
                yield MutationDraft(
                    "POLICY_PORT_REPLACE",
                    "firewall",
                    f"change {collection}[{index}] destination port from {current} to {candidate}",
                    [
                        _replace(
                            "policies.json",
                            f"/{collection}/{index}/port",
                            current,
                            candidate,
                        )
                    ],
                    {"collection": collection, "index": index},
                )


def policy_port_restriction_remove(model: SemanticModel) -> Iterable[MutationDraft]:
    if not _policy_enabled(model):
        return
    for collection in ("policies", "vlan_policies"):
        for index, rule in enumerate(model.bundle.policy.get(collection, [])):
            for field in ("port", "ports"):
                if field not in rule:
                    continue
                yield MutationDraft(
                    "POLICY_PORT_RESTRICTION_REMOVE",
                    "firewall",
                    f"remove destination port restriction from {collection}[{index}]",
                    [
                        _remove(
                            "policies.json",
                            f"/{collection}/{index}/{field}",
                            rule[field],
                        )
                    ],
                    {"collection": collection, "index": index, "field": field},
                )


def policy_port_list_remove(model: SemanticModel) -> Iterable[MutationDraft]:
    if not _policy_enabled(model):
        return
    for collection in ("policies", "vlan_policies"):
        for index, rule in enumerate(model.bundle.policy.get(collection, [])):
            ports = rule.get("ports")
            if not isinstance(ports, list) or len(ports) <= 1:
                continue
            for port in ports:
                new = [value for value in ports if value != port]
                yield MutationDraft(
                    "POLICY_PORT_LIST_REMOVE",
                    "firewall",
                    f"remove port {port} from {collection}[{index}]",
                    [
                        _replace(
                            "policies.json",
                            f"/{collection}/{index}/ports",
                            ports,
                            new,
                        )
                    ],
                    {"collection": collection, "index": index, "port": port},
                )


def policy_port_list_add(model: SemanticModel) -> Iterable[MutationDraft]:
    if not _policy_enabled(model):
        return
    for collection in ("policies", "vlan_policies"):
        for index, rule in enumerate(model.bundle.policy.get(collection, [])):
            ports = rule.get("ports")
            protocol = rule.get("protocol", "any")
            if not isinstance(ports, list) or protocol not in ("tcp", "udp"):
                continue
            for port in _service_port_candidates(model, collection, rule, protocol):
                if port in ports:
                    continue
                new = ports + [port]
                yield MutationDraft(
                    "POLICY_PORT_LIST_ADD",
                    "firewall",
                    f"add port {port} to {collection}[{index}]",
                    [
                        _replace(
                            "policies.json",
                            f"/{collection}/{index}/ports",
                            ports,
                            new,
                        )
                    ],
                    {"collection": collection, "index": index, "port": port},
                )


def _port_set(rule: dict) -> set[int] | None:
    if "port" in rule:
        return {rule["port"]}
    if "ports" in rule:
        return set(rule["ports"])
    return None


def _protocols_overlap(first: dict, second: dict) -> bool:
    a = first.get("protocol", "any")
    b = second.get("protocol", "any")
    return a == "any" or b == "any" or a == b


def _ports_overlap(first: dict, second: dict) -> bool:
    a = _port_set(first)
    b = _port_set(second)
    return a is None or b is None or bool(a & b)


def _same_policy_scope(collection: str, first: dict, second: dict) -> bool:
    if collection == "policies":
        return (
            first.get("source") == second.get("source")
            and first.get("destination") == second.get("destination")
        )
    return (
        first.get("source_vlan") == second.get("source_vlan")
        and first.get("destination_vlan") == second.get("destination_vlan")
    )


def policy_order_swap(model: SemanticModel) -> Iterable[MutationDraft]:
    if not _policy_enabled(model):
        return
    for collection in ("policies", "vlan_policies"):
        rules = model.bundle.policy.get(collection, [])
        for first_index in range(len(rules)):
            for second_index in range(first_index + 1, len(rules)):
                first = rules[first_index]
                second = rules[second_index]
                if first.get("action") == second.get("action"):
                    continue
                if not _same_policy_scope(collection, first, second):
                    continue
                if not _protocols_overlap(first, second):
                    continue
                if not _ports_overlap(first, second):
                    continue
                swapped = copy.deepcopy(rules)
                swapped[first_index], swapped[second_index] = (
                    swapped[second_index],
                    swapped[first_index],
                )
                yield MutationDraft(
                    "POLICY_ORDER_SWAP",
                    "firewall",
                    f"swap overlapping {collection}[{first_index}] and {collection}[{second_index}]",
                    [_replace("policies.json", f"/{collection}", rules, swapped)],
                    {
                        "collection": collection,
                        "first_index": first_index,
                        "second_index": second_index,
                    },
                )


def firewall_disable(model: SemanticModel) -> Iterable[MutationDraft]:
    if not _policy_enabled(model):
        return
    operations = []
    if "vlan_policies" in model.bundle.policy:
        operations.append(
            _remove(
                "policies.json",
                "/vlan_policies",
                model.bundle.policy["vlan_policies"],
            )
        )
    operations.append(
        _remove(
            "policies.json",
            "/inter_vlan_default_action",
            model.bundle.policy["inter_vlan_default_action"],
        )
    )
    yield MutationDraft(
        "FIREWALL_DISABLE",
        "firewall",
        "disable inter-vlan firewall enforcement",
        operations,
    )


# Protocol-service rules -----------------------------------------------------
#
# These mutate the optional network.json ``protocol_services`` section (see
# model.py / protocol_validator.py). Lists are replaced whole with the original
# as ``expect`` so a stale baseline fails the patch precondition.

def _router_vlans(model: SemanticModel, router: str | None) -> list[int]:
    return sorted({ref.vlan for ref in model.router_vlans if ref.router_name == router})


def mdns_reflector_scope_leak(model: SemanticModel) -> Iterable[MutationDraft]:
    ref = model.mdns_reflector
    if ref is None:
        return
    old = list(ref.vlans)
    for vlan in _router_vlans(model, ref.router):
        if vlan in ref.vlans:
            continue
        yield MutationDraft(
            "MDNS_REFLECTOR_SCOPE_LEAK",
            "mdns",
            f"extend mdns reflection on {ref.router} to vlan {vlan}",
            [_replace("network.json", f"{ref.path}/vlans", old, old + [vlan])],
            {"router": ref.router, "added_vlan": vlan, "original_vlans": old},
        )


def mdns_service_filter_leak(model: SemanticModel) -> Iterable[MutationDraft]:
    ref = model.mdns_reflector
    if ref is None or ref.reflect_filters is None:
        return
    filters = list(ref.reflect_filters)
    yield MutationDraft(
        "MDNS_SERVICE_FILTER_LEAK",
        "mdns",
        f"remove the mdns reflector service-type allowlist on {ref.router}",
        [_remove("network.json", f"{ref.path}/reflect_filters", filters)],
        {"router": ref.router, "removed_filters": filters, "vlans": list(ref.vlans)},
    )


def upnp_untrusted_client_mapping(model: SemanticModel) -> Iterable[MutationDraft]:
    ref = model.upnp
    if ref is None:
        return
    original = model.bundle.network["protocol_services"]["upnp"]["permissions"]
    # A VLAN is already trusted when some allow line covers it.
    trusted = {p.vlan for p in ref.permissions if p.action == "allow"}
    if None in trusted:
        return
    for template in ref.permissions:
        if template.action != "allow":
            continue
        for vlan in _router_vlans(model, ref.router):
            if vlan in trusted:
                continue
            # Insert ahead of the template and of any line that names this
            # VLAN, so first-match evaluation cannot shadow the new allow.
            position = min([template.index] + [p.index for p in ref.permissions if p.vlan == vlan])
            line = dict(original[template.index], vlan=vlan)
            new = original[:position] + [line] + original[position:]
            yield MutationDraft(
                "UPNP_UNTRUSTED_CLIENT_MAPPING",
                "upnp",
                f"allow upnp mappings from vlan {vlan} for external ports "
                f"{template.external_ports} on {ref.router}",
                [_replace("network.json", f"{ref.path}/permissions", original, new)],
                {"router": ref.router, "added_vlan": vlan, "template_index": template.index,
                 "inserted_index": position},
            )


def upnp_third_party_mapping(model: SemanticModel) -> Iterable[MutationDraft]:
    ref = model.upnp
    if ref is None or ref.secure_mode is not True:
        return
    yield MutationDraft(
        "UPNP_THIRD_PARTY_MAPPING",
        "upnp",
        f"disable upnp secure mode on {ref.router} so clients can map other hosts",
        [_replace("network.json", f"{ref.path}/secure_mode", True, False)],
        {"router": ref.router},
    )


def igmp_nonmember_flood(model: SemanticModel) -> Iterable[MutationDraft]:
    ref = model.igmp_snooping
    if ref is None:
        return
    old = list(ref.flood_hosts)
    for host in sorted(model.hosts):
        port = model.access_port_for_host(host)
        if host in ref.flood_hosts or port is None or port.switch_name not in ref.switches:
            continue
        yield MutationDraft(
            "IGMP_NONMEMBER_FLOOD",
            "multicast",
            f"force multicast flooding on {port.switch_name} access port for {host}",
            [_replace("network.json", f"{ref.path}/flood_hosts", old, old + [host])],
            {"switch": port.switch_name, "host": host, "vlan": port.vlan},
        )


def igmp_intervlan_forward_leak(model: SemanticModel) -> Iterable[MutationDraft]:
    ref = model.igmp_proxy
    if ref is None:
        return
    original = model.bundle.network["protocol_services"]["igmp_proxy"]["downstream"]
    # Reuse an existing whitelist so the leaked VLAN is offered the same groups.
    whitelist = next((list(entry.whitelist) for entry in ref.downstream if entry.whitelist), None)
    used = set(ref.downstream_vlans) | {ref.upstream_vlan}
    for vlan in _router_vlans(model, ref.router):
        if vlan in used:
            continue
        entry = {"vlan": vlan} if whitelist is None else {"vlan": vlan, "whitelist": whitelist}
        yield MutationDraft(
            "IGMP_INTERVLAN_FORWARD_LEAK",
            "multicast",
            f"make vlan {vlan} an igmp proxy downstream on {ref.router}",
            [_replace("network.json", f"{ref.path}/downstream", original, original + [entry])],
            {"router": ref.router, "added_vlan": vlan, "upstream_vlan": ref.upstream_vlan},
        )


def hairpin_source_scope_bypass(model: SemanticModel) -> Iterable[MutationDraft]:
    for ref in model.nat_reflections:
        old = list(ref.source_vlans)
        router = ref.router
        for vlan in _router_vlans(model, router):
            if vlan in ref.source_vlans:
                continue
            yield MutationDraft(
                "HAIRPIN_SOURCE_SCOPE_BYPASS",
                "nat",
                f"admit vlan {vlan} to nat reflection {ref.protocol}/{ref.external_port} on {router}",
                [_replace("network.json", f"{ref.path}/source_vlans", old, old + [vlan])],
                {"router": router, "index": ref.index, "added_vlan": vlan,
                 "external_port": ref.external_port},
            )


def hairpin_wrong_backend(model: SemanticModel) -> Iterable[MutationDraft]:
    for ref in model.nat_reflections:
        if ref.backend is None or ref.protocol is None:
            continue
        backend_vlans = model.host_vlans.get(ref.backend, set())
        candidates = [
            host for host in model.hosts
            if host != ref.backend
            and ref.backend_port in model.services_by_host.get(host, {}).get(ref.protocol, set())
        ]
        # Same-VLAN alternates first: the most plausible misconfiguration.
        candidates.sort(key=lambda host: (not (model.host_vlans.get(host, set()) & backend_vlans), host))
        for host in candidates:
            yield MutationDraft(
                "HAIRPIN_WRONG_BACKEND",
                "nat",
                f"retarget nat reflection {ref.protocol}/{ref.external_port} from {ref.backend} to {host}",
                [_replace("network.json", f"{ref.path}/backend", ref.backend, host)],
                {"index": ref.index, "from_backend": ref.backend, "to_backend": host,
                 "external_port": ref.external_port},
            )


RULES = (
    RuleDefinition(
        "ACCESS_VLAN_REASSIGN",
        "layer2",
        "move an access port to another vlan already present in the config",
        access_vlan_reassign,
    ),
    RuleDefinition(
        "TRUNK_VLAN_REMOVE",
        "layer2",
        "remove one vlan from a multi-vlan trunk",
        trunk_vlan_remove,
    ),
    RuleDefinition(
        "TRUNK_VLAN_ADD",
        "layer2",
        "add another configured vlan to a trunk",
        trunk_vlan_add,
    ),
    RuleDefinition(
        "TRUNK_VLAN_REPLACE",
        "layer2",
        "replace one allowed trunk vlan with another configured vlan",
        trunk_vlan_replace,
    ),
    RuleDefinition(
        "TRUNK_TO_ACCESS",
        "layer2",
        "change a trunk port into an access port using one of its allowed vlans",
        trunk_to_access,
    ),
    RuleDefinition(
        "HOST_GATEWAY_WRONG",
        "layer3",
        "replace a host gateway with another on-link address",
        host_gateway_wrong,
    ),
    RuleDefinition(
        "HOST_PREFIX_CHANGE",
        "layer3",
        "change a host prefix length by one while keeping its gateway on-link",
        host_prefix_change,
    ),
    RuleDefinition(
        "ROUTER_GATEWAY_CHANGE",
        "layer3",
        "move a router vlan interface address to another unused address in its subnet",
        router_gateway_change,
    ),
    RuleDefinition(
        "ROUTER_PREFIX_CHANGE",
        "layer3",
        "change a router vlan interface prefix length by one",
        router_prefix_change,
    ),
    RuleDefinition(
        "POLICY_ACTION_FLIP",
        "firewall",
        "flip an allow rule to deny or a deny rule to allow",
        policy_action_flip,
    ),
    RuleDefinition(
        "DEFAULT_ACTION_FLIP",
        "firewall",
        "flip the inter-vlan default action",
        default_action_flip,
    ),
    RuleDefinition(
        "POLICY_DELETE",
        "firewall",
        "remove one host or vlan policy rule",
        policy_delete,
    ),
    RuleDefinition(
        "POLICY_DIRECTION_REVERSE",
        "firewall",
        "reverse the source and destination of one policy rule",
        policy_direction_reverse,
    ),
    RuleDefinition(
        "POLICY_HOST_ENDPOINT_REPLACE",
        "firewall",
        "replace a host policy endpoint with another host discovered from the config",
        policy_host_endpoint_replace,
    ),
    RuleDefinition(
        "POLICY_VLAN_ENDPOINT_REPLACE",
        "firewall",
        "replace a vlan policy endpoint with another routed vlan",
        policy_vlan_endpoint_replace,
    ),
    RuleDefinition(
        "POLICY_PROTOCOL_SWAP",
        "firewall",
        "replace a rule protocol with another protocol supported by the compiler",
        policy_protocol_swap,
    ),
    RuleDefinition(
        "POLICY_PORT_REPLACE",
        "firewall",
        "replace a single destination port with a declared service port in the destination scope",
        policy_port_replace,
    ),
    RuleDefinition(
        "POLICY_PORT_RESTRICTION_REMOVE",
        "firewall",
        "remove a port restriction so the rule applies to all ports of its protocol",
        policy_port_restriction_remove,
    ),
    RuleDefinition(
        "POLICY_PORT_LIST_REMOVE",
        "firewall",
        "remove one port from a multi-port rule",
        policy_port_list_remove,
    ),
    RuleDefinition(
        "POLICY_PORT_LIST_ADD",
        "firewall",
        "add a declared destination service port to a multi-port rule",
        policy_port_list_add,
    ),
    RuleDefinition(
        "POLICY_ORDER_SWAP",
        "firewall",
        "swap overlapping rules with different actions when first-match order can matter",
        policy_order_swap,
    ),
    RuleDefinition(
        "FIREWALL_DISABLE",
        "firewall",
        "remove the opt-in fields that enable inter-vlan firewall enforcement",
        firewall_disable,
    ),
    RuleDefinition(
        "MDNS_REFLECTOR_SCOPE_LEAK",
        "mdns",
        "extend mdns reflection to another vlan served by the reflector's router",
        mdns_reflector_scope_leak,
    ),
    RuleDefinition(
        "MDNS_SERVICE_FILTER_LEAK",
        "mdns",
        "remove the mdns reflector service-type allowlist",
        mdns_service_filter_leak,
    ),
    RuleDefinition(
        "UPNP_UNTRUSTED_CLIENT_MAPPING",
        "upnp",
        "allow upnp port mappings from a vlan that no allow line covers",
        upnp_untrusted_client_mapping,
    ),
    RuleDefinition(
        "UPNP_THIRD_PARTY_MAPPING",
        "upnp",
        "disable upnp secure mode so clients can map ports to other hosts",
        upnp_third_party_mapping,
    ),
    RuleDefinition(
        "IGMP_NONMEMBER_FLOOD",
        "multicast",
        "force multicast flooding on a host access port of a snooping switch",
        igmp_nonmember_flood,
    ),
    RuleDefinition(
        "IGMP_INTERVLAN_FORWARD_LEAK",
        "multicast",
        "add a routed vlan as an igmp proxy downstream",
        igmp_intervlan_forward_leak,
    ),
    RuleDefinition(
        "HAIRPIN_SOURCE_SCOPE_BYPASS",
        "nat",
        "admit another routed vlan to a nat reflection source scope",
        hairpin_source_scope_bypass,
    ),
    RuleDefinition(
        "HAIRPIN_WRONG_BACKEND",
        "nat",
        "retarget a nat reflection to another host offering the same service",
        hairpin_wrong_backend,
    ),
)


RULES_BY_NAME = {rule.name: rule for rule in RULES}
