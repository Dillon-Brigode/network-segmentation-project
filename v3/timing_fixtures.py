"""Fixed Mininet fixtures with one engine mutation and one owned TCP witness."""

from dataclasses import dataclass
from ipaddress import IPv4Interface
import json

from permutation_engine import ConfigBundle, Mutation, PermutationEngine
from verifier.topology import ForwardingModel
from verifier.v3_campaign import connected

from .scanner.model import validate


RULES = ("POLICY_ACTION_FLIP", "TRUNK_VLAN_ADD", "ROUTER_PREFIX_CHANGE")
SOURCE, DESTINATION, LEFT, RIGHT, ROUTER = "tmclient", "tmserver", "tms1", "tms2", "tmr1"
TRUNK_PORT = f"{LEFT}-eth2"
SERVER_ROUTER_INTERFACE = f"{ROUTER}-eth0.20"
PORT = 47881
CONTROL_ID, PATH_ID = "health", "test-path"


@dataclass(frozen=True)
class Fixture:
    rule: str
    baseline: ConfigBundle
    mutant: ConfigBundle
    mutation: Mutation
    source: str
    destination: str
    source_ip: str
    destination_ip: str
    port: int
    expected_reachable: bool
    fault_verdict: str


def link(first, second, first_port, second_port, **settings):
    return {"node1": first, "node2": second,
            "node1_port": first_port, "node2_port": second_port,
            "node1_interface": f"{first}-eth{first_port}",
            "node2_interface": f"{second}-eth{second_port}", **settings}


def make_fixture(rule):
    """Generate and independently model the exact mutation before opening the lab."""
    if rule not in RULES:
        raise ValueError(f"No timing fixture for {rule!r}")
    trunk_case = rule == "TRUNK_VLAN_ADD"
    source_ip = "198.51.100.2" if trunk_case else "192.0.2.2"
    destination_ip = "198.51.100.130"
    baseline = ConfigBundle(
        {"name": "Timing TCP witnesses", "nodes": [
            {"name": SOURCE, "type": "host", "ip": f"{source_ip}/24",
             "default_route": "via 198.51.100.1" if trunk_case else "via 192.0.2.1"},
            {"name": DESTINATION, "type": "host", "ip": f"{destination_ip}/24",
             "default_route": "via 198.51.100.1",
             "services": [{"protocol": "tcp", "port": PORT}]},
            {"name": LEFT, "type": "switch"}, {"name": RIGHT, "type": "switch"},
            {"name": ROUTER, "type": "router"},
        ]},
        {"links": [
            link(SOURCE, LEFT, 0, 1, node2_switch_port={"mode": "access", "vlan": 20 if trunk_case else 10}),
            link(DESTINATION, RIGHT, 0, 1, node2_switch_port={"mode": "access", "vlan": 20}),
            link(LEFT, RIGHT, 2, 2, node1_switch_port={"mode": "trunk", "allowed_vlans": [10] if trunk_case else [10, 20]},
                 node2_switch_port={"mode": "trunk", "allowed_vlans": [10, 20]}),
            link(ROUTER, LEFT, 0, 3, node1_vlan_interfaces=[
                {"vlan": 10, "ip": "192.0.2.1/24"}, {"vlan": 20, "ip": "198.51.100.1/24"},
            ], node2_switch_port={"mode": "trunk", "allowed_vlans": [10, 20]}),
        ]},
        {"policies": [{"source": SOURCE, "destination": DESTINATION,
                       "protocol": "tcp", "port": PORT, "action": "allow"}],
         "inter_vlan_default_action": "deny"},
    )
    metadata = {
        "TRUNK_VLAN_ADD": {"switch": LEFT, "peer": RIGHT, "vlan": 20},
        "ROUTER_PREFIX_CHANGE": {"router": ROUTER, "vlan": 20, "from_prefix": 24, "to_prefix": 25},
        "POLICY_ACTION_FLIP": {"collection": "policies", "index": 0},
    }[rule]
    engine = PermutationEngine(baseline)
    candidates = [mutation for mutation in engine.generate([rule]).mutations if mutation.metadata == metadata]
    if len(candidates) != 1:
        raise ValueError(f"Expected one {rule} mutation for the fixture, found {len(candidates)}")
    mutation = candidates[0]
    mutant = engine.apply(mutation)
    expected = not trunk_case
    if (connected(ForwardingModel(baseline), SOURCE, destination_ip, PORT) != expected
            or connected(ForwardingModel(mutant), SOURCE, destination_ip, PORT) == expected):
        raise ValueError(f"{rule} does not change the witness path in the forwarding model")
    return Fixture(rule, baseline, mutant, mutation, SOURCE, DESTINATION, source_ip, destination_ip, PORT, expected,
                   "unexpected_unreachability" if expected else "unexpected_reachability")


def scanner_plan(fixture, pids):
    """Keep one intent for all phases, including the local listener control."""
    common = {"kind": "tcp", "host": fixture.destination_ip, "port": fixture.port,
              "identity": fixture.destination, "timeout": 0.5}
    return validate({"schema": "netfish.scanner/v3", "endpoints": {
        fixture.source: {"ip": fixture.source_ip, "transport": {"kind": "pid", "pid": pids[fixture.source]}},
        fixture.destination: {"ip": fixture.destination_ip,
                              "transport": {"kind": "pid", "pid": pids[fixture.destination]}},
    }, "checks": [dict(common, id=CONTROL_ID, source=fixture.destination, expect=True),
                   dict(common, id=PATH_ID, source=fixture.source, expect=fixture.expected_reachable,
                        controls=[CONTROL_ID], classes=[fixture.rule])]})


def set_fault(runtime, fixture, enabled):
    """Apply the selected in-place setting and check it before timing probes."""
    operation, = fixture.mutation.operations
    previous, target = (operation["expect"], operation["value"]) if enabled else (operation["value"], operation["expect"])
    if fixture.rule == "TRUNK_VLAN_ADD":
        runtime.command(LEFT, ["ovs-vsctl", "--timeout=4", "set", "Port", TRUNK_PORT,
                               "trunks=" + ",".join(map(str, target))])
        observed = json.loads(runtime.command(LEFT, ["ovs-vsctl", "--timeout=4", "get", "Port", TRUNK_PORT, "trunks"]))
        if not isinstance(observed, list) or sorted(observed) != sorted(target):
            raise ValueError("Installed trunk VLANs differ from the selected fixture state")
    elif fixture.rule == "ROUTER_PREFIX_CHANGE":
        prefix = ["ip", "-4", "address"]
        def current_addresses():
            interfaces = json.loads(runtime.command(ROUTER, ["ip", "-j", "-4", "address", "show", "dev",
                                                              SERVER_ROUTER_INTERFACE]))
            return {IPv4Interface(f"{address['local']}/{address['prefixlen']}")
                    for interface in interfaces for address in interface["addr_info"]}

        observed = current_addresses()
        if not enabled and observed == {IPv4Interface(target)}:
            return
        previous_installed = observed == {IPv4Interface(previous)}
        if not previous_installed and (observed or enabled):
            raise ValueError("The router address differs from the expected pre-transition state")
        if previous_installed:
            runtime.command(ROUTER, [*prefix, "del", previous, "dev", SERVER_ROUTER_INTERFACE])
        try:
            runtime.command(ROUTER, [*prefix, "add", target, "dev", SERVER_ROUTER_INTERFACE])
        except Exception:
            if previous_installed:
                runtime.command(ROUTER, [*prefix, "add", previous, "dev", SERVER_ROUTER_INTERFACE])
            raise
        if current_addresses() != {IPv4Interface(target)}:
            raise ValueError("Installed router prefix differs from the selected fixture state")
    else:
        before, after = (fixture.baseline, fixture.mutant) if enabled else (fixture.mutant, fixture.baseline)
        commands = [runtime.dependencies.compile_policy(bundle.network, bundle.links, bundle.policy)[1]
                    for bundle in (before, after)]
        old_rules, new_rules = [[command[4:] for command in variant if command[2:4] == ["-A", "NETFISH_VLAN"]]
                                for variant in commands]
        if len(old_rules) != len(new_rules):
            raise ValueError("Policy fixture must preserve chain structure")
        (index, match), = [(n, new) for n, (old, new) in enumerate(zip(old_rules, new_rules), start=1) if old != new]
        runtime.command(ROUTER, ["iptables", "-w", "-R", "NETFISH_VLAN", str(index), *match])
        runtime.command(ROUTER, ["iptables", "-w", "-C", "NETFISH_VLAN", *match])
