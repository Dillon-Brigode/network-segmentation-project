import importlib.util
from ipaddress import IPv4Address, IPv4Interface
import json
from pathlib import Path
import sys
import tempfile
import unittest

from network_policy import compile_policy

ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / "config" / "super large network"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scanner_1.0"))
from permutation_engine.model import ConfigBundle, SemanticModel
from permutation_engine.validator import validate_bundle
from planning import make_plan

spec = importlib.util.spec_from_file_location(
    "generate_super_large_network", ROOT / "examples" / "generate_super_large_network.py")
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)


class SuperLargeNetworkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = ConfigBundle.load(FOLDER)
        cls.model = SemanticModel.build(cls.bundle)

    def test_inventory_addresses_and_interfaces(self):
        validate_bundle(self.bundle)
        self.assertEqual(len(self.model.hosts), 1000)
        self.assertEqual(len(self.model.switches), 61)
        self.assertEqual(self.model.routers, ["r1"])
        self.assertEqual(len(self.bundle.links["links"]), 1061)
        self.assertEqual(len(self.model.router_vlans), 50)
        gateways = {ref.vlan: IPv4Interface(ref.ip) for ref in self.model.router_vlans}
        addresses = {gateway.ip for gateway in gateways.values()}
        for name in self.model.hosts:
            node = self.model.node_by_name[name]
            ip = IPv4Interface(node["ip"])
            memberships = self.model.host_vlans[name]
            self.assertEqual(len(memberships), 1)
            gateway = gateways[next(iter(memberships))]
            self.assertEqual(ip.network, gateway.network)
            self.assertEqual(IPv4Address(node["default_route"].split()[1]), gateway.ip)
            self.assertNotIn(ip.ip, addresses)
            addresses.add(ip.ip)
        for link in self.bundle.links["links"]:
            for endpoint in ("node1", "node2"):
                self.assertLessEqual(len(link[f"{endpoint}_interface"]), 15)
                for vlan in link.get(f"{endpoint}_vlan_interfaces", []):
                    self.assertLessEqual(len(f"{link[f'{endpoint}_interface']}.{vlan['vlan']}"), 15)

    def test_every_vlan_has_a_complete_l2_path_to_its_gateway(self):
        # Follow only trunks carrying this VLAN; other site/zone ports must not leak it.
        for vlan in self.model.routed_vlans:
            with self.subTest(vlan=vlan):
                adjacency = {}
                for link in self.bundle.links["links"]:
                    a, b = link["node1"], link["node2"]
                    if a not in self.model.switches or b not in self.model.switches:
                        continue
                    ports = [link[f"{endpoint}_switch_port"] for endpoint in ("node1", "node2")]
                    if all(port["mode"] == "trunk" and vlan in port["allowed_vlans"] for port in ports):
                        adjacency.setdefault(a, set()).add(b)
                        adjacency.setdefault(b, set()).add(a)
                reached, pending = set(), ["s0"]
                while pending:
                    switch = pending.pop()
                    if switch not in reached:
                        reached.add(switch)
                        pending.extend(adjacency.get(switch, set()) - reached)
                self.assertEqual(len(reached), 3)  # core, one distribution, one access
                access = [ref for ref in self.model.access_ports if ref.vlan == vlan]
                self.assertEqual(len(access), 20)
                self.assertTrue(all(ref.switch_name in reached for ref in access))
                self.assertEqual(len(self.model.hosts_by_vlan[vlan]), 20)
                gateway = next(ref for ref in self.model.router_vlans if ref.vlan == vlan)
                link = self.bundle.links["links"][gateway.link_index]
                self.assertIn(vlan, link["node2_switch_port"]["allowed_vlans"])

    def test_compiled_policy_enforces_direction_and_host_exception(self):
        router, commands = compile_policy(self.bundle.network, self.bundle.links, self.bundle.policy)
        self.assertEqual(router, "r1")
        rules = [dict(zip(command[4::2], command[5::2]))
                 for command in commands if command[2:4] == ["-A", "NETFISH_VLAN"]]

        def verdict(source, destination, protocol, port=None, state="NEW"):
            source_node = self.model.node_by_name[source]
            destination_node = self.model.node_by_name[destination]
            source_vlan = next(iter(self.model.host_vlans[source]))
            destination_vlan = next(iter(self.model.host_vlans[destination]))
            packet = {"-s": str(IPv4Interface(source_node["ip"]).ip),
                      "-d": str(IPv4Interface(destination_node["ip"]).ip),
                      "-i": f"r1-eth0.{source_vlan}", "-o": f"r1-eth0.{destination_vlan}",
                      "-p": protocol, "--dport": str(port)}
            for rule in rules:
                if "--ctstate" in rule and state not in rule["--ctstate"].split(","):
                    continue
                if all(packet[key] == value for key, value in rule.items() if key in packet):
                    return rule["-j"]

        cases = [
            ("h0011001", "h0012001", "tcp", 8080, "NEW", "ACCEPT"),
            ("h0011001", "h0012001", "tcp", 22, "NEW", "DROP"),
            ("h0011001", "h0012001", "icmp", None, "NEW", "DROP"),
            ("h0014001", "h0012001", "tcp", 8080, "NEW", "ACCEPT"),
            ("h0014002", "h0012001", "tcp", 8080, "NEW", "DROP"),
            ("h0015001", "h0012001", "tcp", 8080, "NEW", "DROP"),
            ("h0021001", "h0012001", "tcp", 8080, "NEW", "DROP"),
            ("h0103001", "h0012001", "icmp", None, "NEW", "ACCEPT"),
            ("h0103001", "h0015001", "tcp", 22, "NEW", "ACCEPT"),
            ("h0012001", "h0103001", "tcp", 8080, "NEW", "DROP"),
            ("h0012001", "h0011001", "tcp", 50000, "ESTABLISHED", "ACCEPT"),
            ("h0011001", "h0012001", "tcp", 8080, "INVALID", "DROP"),
        ]
        for source, destination, protocol, port, state, expected in cases:
            with self.subTest(source=source, destination=destination, protocol=protocol, state=state):
                self.assertEqual(verdict(source, destination, protocol, port, state), expected)
        self.assertEqual(len([c for c in commands if c[2] == "-I"]), 50 * 49)

    def test_generated_config_is_reproducible_and_supports_smaller_labs(self):
        self.assertEqual(generator.generate(),
                         (self.bundle.network, self.bundle.links, self.bundle.policy))
        smaller = ConfigBundle(*generator.generate(sites=2, hosts_per_zone=10))
        validate_bundle(smaller)
        self.assertEqual(len(SemanticModel.build(smaller).hosts), 100)
        with tempfile.TemporaryDirectory() as folder:
            generator.write_config(folder, (smaller.network, smaller.links, smaller.policy))
            self.assertEqual(ConfigBundle.load(folder).baseline_hash(), smaller.baseline_hash())
            original = (Path(folder) / "network.json").read_text()
            with self.assertRaisesRegex(ValueError, "already exists"):
                generator.write_config(folder, generator.generate())
            self.assertEqual((Path(folder) / "network.json").read_text(), original)

    def test_generator_rejects_addressing_overflow(self):
        for sites, hosts in ((0, 20), (201, 20), (10, 0), (10, 246), (True, 20)):
            with self.subTest(sites=sites, hosts=hosts), self.assertRaises(ValueError):
                generator.generate(sites, hosts)

    def test_scanner_can_plan_bounded_site_and_cross_site_groups(self):
        for vlans, count in (([11, 12, 13, 14, 15], 100),
                             ([11, 12, 13, 21, 22, 23], 120),
                             ([101, 102, 103, 104, 105], 100)):
            with self.subTest(vlans=vlans):
                plan = make_plan(FOLDER, vlans=vlans, observer_switch="s0")
                self.assertEqual(len(plan["targets"]), count)
                self.assertEqual(plan["tcp_ports"], [8080])
                host_addresses = {IPv4Interface(node["ip"]).ip
                                  for node in self.bundle.network["nodes"] if node["type"] == "host"}
                for source in plan["sources"]:
                    self.assertNotIn(IPv4Interface(source["address"]).ip, host_addresses)
        with self.assertRaisesRegex(ValueError, "32 VLANs"):
            make_plan(FOLDER)


if __name__ == "__main__":
    unittest.main()
