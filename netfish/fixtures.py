"""Versioned copies of the three base topologies with explicit experiment intent."""
import hashlib
from ipaddress import IPv4Interface
import json
from pathlib import Path

from permutation_engine import ConfigBundle, PermutationEngine, SemanticModel, validate_bundle
from permutation_engine.model import PROTOCOL_SERVICES_KEY
from .catalog import (ADMIN_PORT, APP_PORT, BASE_CONFIGS, CONTROL_PORT, EXTERNAL_PORT, MCAST_GROUP,
                      MCAST_PORT, WAN_CLIENT, WAN_ROUTER)
from .compat import ROOT


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n")
    temporary.replace(path)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def roles_for(bundle):
    model = SemanticModel.build(bundle)
    vlans = sorted(model.routed_vlans)
    if len(vlans) < 3:
        raise ValueError("Protocol fixtures require at least three routed VLANs")
    trusted, servers, restricted = vlans[0], vlans[1], vlans[-1]
    local = sorted(model.hosts_by_vlan[trusted])
    backends = sorted(model.hosts_by_vlan[servers])
    guests = sorted(model.hosts_by_vlan[restricted])
    if len(local) < 3 or len(backends) < 2 or not guests:
        raise ValueError("Fixture needs three trusted hosts, two server hosts, and one restricted host")
    guest = next((name for name in guests if name.startswith("guest")), guests[0])
    names = {"client": local[0], "peer": local[1], "nonmember": local[2],
             "server": backends[0], "alternate": backends[1], "restricted": guest}
    roles = {}
    for role, name in names.items():
        access = [port for port in model.access_ports if port.peer_name == name]
        if len(access) != 1:
            raise ValueError(f"{name} needs exactly one access connection")
        port = access[0]
        link = bundle.links["links"][port.link_index]
        address = IPv4Interface(model.node_by_name[name]["ip"])
        gateway = next(ref for ref in model.router_vlans if ref.vlan == port.vlan)
        roles[role] = {"name": name, "ip": str(address.ip), "subnet": str(address.network),
                       "vlan": port.vlan, "interface": link[f"{port.other_endpoint}_interface"],
                       "switch": port.switch_name, "switch_port": link[f"{port.switch_endpoint}_interface"],
                       "gateway": str(IPv4Interface(gateway.ip).ip),
                       "router_interface": f"{gateway.interface}.{gateway.vlan}"}
    return roles


def protocol_intent(recipe, roles):
    """Frozen desired behavior, separate from fault-stage test assertions."""
    if recipe.family == "firewall":
        return {"source": roles["client"]["name"], "destination": roles["server"]["name"],
                "allow_tcp_ports": [APP_PORT], "deny_tcp_ports": [ADMIN_PORT]}
    if recipe.family == "mdns":
        return {"reflection_vlan_pair": [roles["client"]["vlan"], roles["server"]["vlan"]],
                "restricted_vlan": roles["restricted"]["vlan"], "restricted_discovery_allowed": False,
                "reflected_types": ["_ipp._tcp"] if recipe.id == "MDNS_SERVICE_FILTER_LEAK" else ["_ipp._tcp", "_ssh._tcp"],
                "publisher_local_types": ["_ipp._tcp", "_ssh._tcp"]}
    if recipe.family == "upnp":
        return {"mapping_requester_subnets": [roles["client"]["subnet"]], "mapping_target_must_be_requester": True,
                "wan_access_requires_authorized_mapping": True}
    if recipe.family == "multicast":
        flood = recipe.id == "IGMP_NONMEMBER_FLOOD"
        return {"group": MCAST_GROUP, "data_protocol": "udp", "data_port": MCAST_PORT,
                "allowed_receiver": roles["peer" if flood else "client"]["name"],
                "excluded_receiver": roles["nonmember" if flood else "restricted"]["name"],
                "property": "no delivery to a nonmember switch port" if flood else "no multicast forwarding into the restricted VLAN",
                "excluded_joins_group": not flood}
    return {"external_address": WAN_ROUTER, "external_port": EXTERNAL_PORT,
            "backend": roles["server"]["ip"], "backend_port": APP_PORT, "backend_identity": "server",
            "permitted_source_subnets": [roles["client"]["subnet"]], "direct_restricted_access_allowed": False}


def protocol_services(recipe, roles, router):
    """The engine-visible ``protocol_services`` section for one protocol fixture.

    Only the section for the recipe's family is emitted, so the engine rule for
    the recipe is the sole source of the fault. Each section describes the
    baseline (non-fault) daemon behavior the scenario renders.
    """
    client, server, restricted = roles["client"], roles["server"], roles["restricted"]
    if recipe.family == "mdns":
        reflector = {"router": router, "vlans": [client["vlan"], server["vlan"]]}
        if recipe.id == "MDNS_SERVICE_FILTER_LEAK":
            reflector["reflect_filters"] = ["_ipp._tcp.local"]
        return {"mdns_reflector": reflector}
    if recipe.family == "upnp":
        return {"upnp": {"router": router, "secure_mode": True, "permissions": [
            {"action": "allow", "vlan": client["vlan"], "external_ports": f"{EXTERNAL_PORT}-{CONTROL_PORT}",
             "internal_ports": str(APP_PORT)},
            {"action": "deny", "vlan": None, "external_ports": "0-65535", "internal_ports": "0-65535"}]}}
    if recipe.id == "IGMP_NONMEMBER_FLOOD":
        return {"igmp_snooping": {"switches": [roles["nonmember"]["switch"]], "flood_hosts": []}}
    if recipe.id == "IGMP_INTERVLAN_FORWARD_LEAK":
        return {"igmp_proxy": {"router": router, "upstream_vlan": server["vlan"],
                               "downstream": [{"vlan": client["vlan"], "whitelist": [f"{MCAST_GROUP}/32"]}]}}
    if recipe.family == "nat":
        return {"nat_reflection": [{"router": router, "protocol": "tcp", "external_port": EXTERNAL_PORT,
                                    "backend": server["name"], "backend_port": APP_PORT,
                                    "source_vlans": [client["vlan"]]}]}
    return None


# Which engine candidate is the recipe's fault. Firewall selectors match the
# fixture policies; protocol selectors match the rule metadata against roles.
SELECTORS = {
    "POLICY_PORT_REPLACE": lambda item, roles: any(op.get("path") == "/policies/0/port" and
                                                   op.get("value") == ADMIN_PORT for op in item.operations),
    "POLICY_ORDER_SWAP": lambda item, roles: item.metadata.get("first_index") == 0 and
                                             item.metadata.get("second_index") == 1,
    "MDNS_REFLECTOR_SCOPE_LEAK": lambda item, roles: item.metadata.get("added_vlan") == roles["restricted"]["vlan"],
    "MDNS_SERVICE_FILTER_LEAK": lambda item, roles: True,
    "UPNP_UNTRUSTED_CLIENT_MAPPING": lambda item, roles: item.metadata.get("added_vlan") == roles["restricted"]["vlan"],
    "UPNP_THIRD_PARTY_MAPPING": lambda item, roles: True,
    "IGMP_NONMEMBER_FLOOD": lambda item, roles: item.metadata.get("host") == roles["nonmember"]["name"],
    "IGMP_INTERVLAN_FORWARD_LEAK": lambda item, roles: item.metadata.get("added_vlan") == roles["restricted"]["vlan"],
    "HAIRPIN_SOURCE_SCOPE_BYPASS": lambda item, roles: item.metadata.get("added_vlan") == roles["restricted"]["vlan"],
    "HAIRPIN_WRONG_BACKEND": lambda item, roles: item.metadata.get("to_backend") == roles["alternate"]["name"],
}


def make_fixture(config, recipe):
    if config not in BASE_CONFIGS:
        raise ValueError("Only the three core configs are supported")
    original = ConfigBundle.load(ROOT / "networks" / BASE_CONFIGS[config])
    validate_bundle(original)
    baseline = original.clone()
    roles = roles_for(baseline)
    reserved = {APP_PORT, ADMIN_PORT, MCAST_PORT}
    if any(service.get("port") in reserved for node in baseline.network["nodes"]
           for service in node.get("services", [])):
        raise ValueError("Base configuration already uses a reserved fixture port")
    nodes = {node["name"]: node for node in baseline.network["nodes"]}
    if recipe.family == "firewall":
        nodes[roles["server"]["name"]].setdefault("services", []).extend([
            {"name": "v3-application", "protocol": "tcp", "port": APP_PORT},
            {"name": "v3-administration", "protocol": "tcp", "port": ADMIN_PORT},
        ])
        common = {"source": roles["client"]["name"], "destination": roles["server"]["name"], "protocol": "tcp"}
        # Deny fallbacks seal just the two fixture ports. Otherwise removing
        # the narrow application allow can fall through to a broad base VLAN
        # allow (as in the medium topology), hiding the expected lost access.
        rules = ([dict(common, port=APP_PORT, action="allow"), dict(common, port=ADMIN_PORT, action="deny"),
                  dict(common, port=APP_PORT, action="deny")]
                 if recipe.id == "POLICY_PORT_REPLACE" else
                 [dict(common, port=ADMIN_PORT, action="deny"), dict(common, action="allow")])
        baseline.policy["policies"] = rules + baseline.policy.get("policies", [])
    else:
        if recipe.family == "nat":
            # Both backends offer the application so a reflection may legally
            # target either one; HAIRPIN_WRONG_BACKEND swaps between them.
            for role in ("server", "alternate"):
                nodes[roles[role]["name"]].setdefault("services", []).append(
                    {"name": "v3-application", "protocol": "tcp", "port": APP_PORT})
        router = next(ref.router_name for ref in SemanticModel.build(baseline).router_vlans
                      if ref.vlan == roles["client"]["vlan"])
        baseline.network[PROTOCOL_SERVICES_KEY] = protocol_services(recipe, roles, router)
    validate_bundle(baseline)
    native_mutation, mutant = None, None
    if recipe.native:
        engine = PermutationEngine(baseline)
        result = engine.generate([recipe.id])
        if recipe.family != "firewall" and result.rejected_candidates:
            raise ValueError(f"Engine rejected {result.rejected_candidates} {recipe.id} fixture mutations")
        candidates = [item for item in result.mutations if SELECTORS[recipe.id](item, roles)]
        if not candidates:
            raise ValueError(f"Engine produced no matching {recipe.id} fixture mutation")
        if recipe.family != "firewall" and len(candidates) != 1:
            raise ValueError(f"Engine produced {len(candidates)} ambiguous {recipe.id} fixture mutations")
        native_mutation = candidates[0].to_dict()
        mutant = engine.apply(candidates[0])
    specification = {"format_version": 3, "kind": "protocol_fixture", "config": config,
                     "recipe": recipe.to_dict(), "original_hash": original.baseline_hash(),
                     "fixture_hash": baseline.baseline_hash(), "roles": roles,
                     "firewall_backend": "iptables-legacy" if recipe.family == "upnp" else "iptables",
                     "wan": {"router": WAN_ROUTER, "client": WAN_CLIENT, "prefix_length": 30,
                             "physical_uplink": False, "default_route": False} if recipe.family in ("upnp", "nat") else None,
                     "intent": protocol_intent(recipe, roles),
                     "expected_fault_effect": {"class": recipe.id, "mechanism": recipe.mechanism,
                                               "changes_desired_intent": False},
                     "ports": {"application": APP_PORT, "administration": ADMIN_PORT,
                               "multicast": MCAST_PORT}, "multicast_group": MCAST_GROUP,
                     "router_interfaces": sorted({f"{ref.interface}.{ref.vlan}" for ref in
                                                   SemanticModel.build(baseline).router_vlans}),
                     "phases": ["baseline", "fault", "restored"],
                     "purpose": "Fixed runtime assertions; every fault is a permutation-engine mutation of the fixture"}
    specification["implementation_hash"] = digest({path.name: path.read_text() for path in Path(__file__).parent.glob("*.py")})
    specification["experiment_hash"] = digest(specification)
    return original, baseline, mutant, native_mutation, specification


def prepare_case(output, config, recipe):
    original, baseline, mutant, mutation, spec = make_fixture(config, recipe)
    folder = Path(output) / config / recipe.id
    original.write(folder / "original")
    baseline.write(folder / "fixture")
    if mutant is not None:
        mutant.write(folder / "mutant")
        write_json(folder / "native_mutation.json", mutation)
    write_json(folder / "experiment.json", spec)
    write_json(folder / "intent.json", spec["intent"])
    write_json(folder / "expected_fault.json", spec["expected_fault_effect"])
    return folder, spec
