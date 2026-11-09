"""pfSense backup import: interfaces, hosts, pf rule order, protocol services, refusals.

The synthetic sample under examples/pfsense-sample-export describes the same
site as the UniFi samples. Variants are built in memory so that each construct
is exercised without extra fixture files. Nothing here talks to a firewall;
fidelity to a real backup still needs one.
"""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import copy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

from permutation_engine import ConfigBundle, PermutationEngine
from parsers import cli, decision_matrix, detect_format, parse_config
from parsers.common import ParseError, write_import
from parsers.pfsense import PfSenseImporter, load_export, parse_leases, parse_xml
from verifier.labels import label_manifest
from verifier.policy import decide

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "examples" / "pfsense-sample-export"
UNIFI = ROOT / "examples" / "unifi-sample-export"
DEPLOYMENT = json.loads((SAMPLE / "deployment.json").read_text())
_SPEC = importlib.util.spec_from_file_location("planning_v2_for_pfsense", ROOT / "batch config" / "planning_v2.py")
planning_v2 = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(planning_v2)
BASE, LEASES, _ = load_export(SAMPLE)


def sample() -> ET.Element:
    return copy.deepcopy(BASE)


def run(root: ET.Element | None = None, deployment: dict | None = None, leases=LEASES):
    return PfSenseImporter(sample() if root is None else root, DEPLOYMENT if deployment is None else deployment, leases).run("test")


def add_rule(root: ET.Element, xml: str, first: bool = False) -> None:
    rule = ET.fromstring(f"<rule>{xml}</rule>")
    filters = root.find("filter")
    filters.insert(0, rule) if first else filters.append(rule)


def only_rules(root: ET.Element, *rules: str) -> ET.Element:
    filters = root.find("filter")
    for rule in list(filters):
        filters.remove(rule)
    for xml in rules:
        add_rule(root, xml)
    return root


def rule(descr, interface, kind="pass", source="<any/>", destination="<any/>", protocol="", extra=""):
    protocol = f"<protocol>{protocol}</protocol>" if protocol else ""
    return (f"<type>{kind}</type><interface>{interface}</interface><ipprotocol>inet</ipprotocol>{protocol}"
            f"<source>{source}</source><destination>{destination}</destination><descr>{descr}</descr>{extra}")


def vlan_rules(policy: dict) -> list[tuple]:
    return [(r["source_vlan"], r["destination_vlan"], r["protocol"], tuple(r.get("ports", [])), r["action"])
            for r in policy.get("vlan_policies", [])]


def host_rules(policy: dict) -> set[tuple]:
    return {(r["source"], r["destination"], r["protocol"], tuple(r.get("ports", [])), r["action"])
            for r in policy.get("policies", [])}


def action(bundle, source_vlan, destination_vlan, port=80, protocol="tcp"):
    return decide(bundle.policy, source_ip="10.255.255.1", destination_ip="10.255.255.2", in_vlan=source_vlan,
                  out_vlan=destination_vlan, port=port, protocol=protocol)


class SampleImportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle, cls.report = run()

    def test_interfaces_become_networks_and_one_switch_per_port(self):
        self.assertEqual((self.report.format, self.report.firewall_model), ("pfsense", "pf"))
        self.assertEqual([(n["interface"], n["name"], n["vlan"], n["tagged"]) for n in self.report.networks],
                         [("lan", "LAN", 1, False), ("opt1", "IOT", 20, True), ("opt2", "CAMERAS", 30, True),
                          ("opt3", "GUEST", 40, True)])
        reasons = {n["name"]: n["reason"] for n in self.report.skipped_networks}
        self.assertIn("WAN-side", reasons["WAN"])
        self.assertEqual(reasons["PRINTERS"], "disabled")
        self.assertIn("VPN", reasons["VPN"])
        self.assertEqual([(d["node"], d["role"]) for d in self.report.devices], [("fw", "gateway"), ("lansw", "modeled switch")])
        uplink = self.bundle.links["links"][0]
        self.assertEqual(uplink["node2_switch_port"], {"mode": "trunk", "allowed_vlans": [1, 20, 30, 40]})
        self.assertEqual(uplink["node1_vlan_interfaces"][0], {"vlan": 1, "ip": "192.168.1.1/24"})
        self.assertTrue(any("untagged" in w and "VLAN 1" in w for w in self.report.warnings))
        self.assertEqual(self.bundle.baseline_hash(), self.report.baseline_hash)

    def test_hosts_come_from_static_mappings_and_active_leases(self):
        hosts = {h["node"]: h for h in self.report.hosts}
        self.assertEqual(set(hosts), {"NAS", "Laptop", "camera1", "camera2", "thermostat", "TV", "guest-phon"})
        self.assertEqual((hosts["thermostat"]["vlan"], hosts["thermostat"]["ip"]), (20, "192.168.20.10/24"))
        self.assertEqual(hosts["guest-phon"]["vlan"], 40)
        self.assertEqual([s["port"] for s in hosts["NAS"]["services"]], [8000, 445])
        self.assertEqual(len({(h["attached_to"], h["port"]) for h in hosts.values()}), 7)
        self.assertEqual([c["label"] for c in self.report.skipped_clients], ["mystery"])
        tv = next(n for n in self.bundle.network["nodes"] if n["name"] == "TV")
        self.assertEqual((tv["default_route"], tv["mac"]), ("via 192.168.20.1", "bb:00:00:00:00:06"))

    def test_rules_follow_pf_order_and_scope(self):
        policy = self.bundle.policy
        self.assertEqual(policy["inter_vlan_default_action"], "deny")
        tcp_any = [r for r in vlan_rules(policy) if r[2] == "any"]
        self.assertEqual(tcp_any, [
            (1, 40, "any", (), "deny"), (1, 20, "any", (), "allow"), (1, 30, "any", (), "allow"), (1, 40, "any", (), "allow"),
            (20, 1, "any", (), "deny"), (20, 30, "any", (), "allow"),
            (30, 1, "any", (), "deny"), (30, 20, "any", (), "deny"), (30, 40, "any", (), "deny"),
            (40, 1, "any", (), "deny"), (40, 20, "any", (), "deny"), (40, 30, "any", (), "deny"),
            (40, 1, "any", (), "allow"), (40, 20, "any", (), "allow"), (40, 30, "any", (), "allow")])
        # The floating rule without quick is a fallback after every interface rule.
        ntp = [r for r in vlan_rules(policy) if r[2] == "udp"]
        self.assertEqual(len(ntp), 12)
        self.assertEqual(vlan_rules(policy)[-12:], ntp)
        rules = host_rules(policy)
        self.assertIn(("TV", "NAS", "tcp", (8000,), "allow"), rules)
        self.assertIn(("guest-phon", "NAS", "tcp", (445,), "allow"), rules)
        self.assertIn(("camera1", "TV", "tcp", (8080,), "deny"), rules)
        reasons = " | ".join(s["reason"] for s in self.report.skipped_rules)
        for text in ("disabled", "IPv6 only", "firewall itself", "'igmp'", "outside the modeled networks"):
            self.assertIn(text, reasons)
        self.assertEqual(self.report.unsupported, [])
        self.assertTrue(all(r["origin"].startswith("filter rule #") for r in self.report.rules))

    def test_same_site_matches_the_unifi_zone_based_export(self):
        _, unifi = parse_config(UNIFI / "zone-based", json.loads((UNIFI / "deployment.json").read_text()))
        ours, theirs = decision_matrix(self.report), decision_matrix(unifi)
        self.assertEqual(len(ours), 32)
        self.assertEqual(ours, theirs)
        self.assertEqual(ours[("observer", 20, "NAS", 8000)], "deny")
        self.assertEqual(ours[("TV", 20, "NAS", 8000)], "allow")
        self.assertEqual(ours[("guest-phon", 40, "NAS", 445)], "allow")
        self.assertEqual(ours[("observer", 1, "camera1", 554)], "allow")

    def test_protocol_services_map_to_the_lab_section(self):
        section = self.bundle.network["protocol_services"]
        self.assertEqual(section["upnp"], {"router": "fw", "secure_mode": True, "permissions": [
            {"action": "allow", "vlan": 20, "external_ports": "1024-65535", "internal_ports": "1024-65535"},
            {"action": "deny", "vlan": None, "external_ports": "0-65535", "internal_ports": "0-65535"}]})
        self.assertEqual(section["igmp_proxy"], {"router": "fw", "upstream_vlan": 1, "downstream": [{"vlan": 20}]})
        self.assertEqual(section["mdns_reflector"], {"router": "fw", "vlans": [1, 20, 30]})
        self.assertEqual(section["nat_reflection"], [{"router": "fw", "protocol": "tcp", "external_port": 8000,
                                                      "backend": "NAS", "backend_port": 8000,
                                                      "source_vlans": [1, 20, 30, 40]}])
        self.assertEqual([m["service"] for m in self.report.protocol_services["mapped"]],
                         ["upnp", "igmp_proxy", "mdns_reflector", "nat_reflection"])
        skipped = self.report.protocol_services["skipped"]
        self.assertEqual(len(skipped), 1)
        self.assertIn("Laptop declares no tcp/22", skipped[0]["reason"])


class RuleSemanticsTests(unittest.TestCase):
    def test_quick_floating_beats_interface_rule_and_non_quick_loses(self):
        allow = rule("allow", "opt1", source="<network>opt1</network>", destination="<network>opt2</network>")
        quick = rule("quick block", "opt1", "block", extra="<floating>yes</floating><quick>yes</quick><direction>in</direction>")
        lazy = rule("lazy block", "opt1", "block", extra="<floating>yes</floating><direction>in</direction>")
        bundle, _ = run(only_rules(sample(), allow, lazy))
        self.assertEqual(action(bundle, 20, 30), "allow", "an interface rule wins over a floating rule without quick")
        self.assertEqual(action(bundle, 20, 1), "deny")
        bundle, _ = run(only_rules(sample(), allow, quick))
        self.assertEqual(action(bundle, 20, 30), "deny", "a quick floating rule wins over the interface rule")

    def test_last_non_quick_floating_rule_wins(self):
        floating = "<floating>yes</floating><direction>in</direction>"
        first = rule("block all", "opt1", "block", extra=floating)
        second = rule("pass web", "opt1", destination="<any/><port>80</port>", protocol="tcp", extra=floating)
        bundle, _ = run(only_rules(sample(), first, second))
        self.assertEqual(action(bundle, 20, 30, 80), "allow")
        self.assertEqual(action(bundle, 20, 30, 22), "deny")
        bundle, _ = run(only_rules(sample(), second, first))
        self.assertEqual(action(bundle, 20, 30, 80), "deny")

    def test_outbound_floating_rule_matches_the_destination_interface(self):
        out = rule("no entry to cameras", "opt2", "block", extra="<floating>yes</floating><quick>yes</quick><direction>out</direction>")
        everything = rule("lan anywhere", "lan", source="<network>lan</network>")
        bundle, _ = run(only_rules(sample(), out, everything))
        self.assertEqual(action(bundle, 1, 30), "deny")
        self.assertEqual(action(bundle, 1, 20), "allow")
        self.assertEqual({(s, d) for s, d, *_ in vlan_rules(bundle.policy) if d == 30}, {(1, 30), (20, 30), (40, 30)})

    def test_interface_group_rules_precede_interface_rules(self):
        root = sample()
        root.append(ET.fromstring("<ifgroups><ifgroupentry><ifname>Untrusted</ifname><members>opt1 opt3</members>"
                                  "</ifgroupentry></ifgroups>"))
        allow = rule("iot to lan", "opt1", source="<network>opt1</network>", destination="<network>lan</network>")
        group = rule("untrusted never reach lan", "Untrusted", "block", destination="<network>lan</network>")
        bundle, report = PfSenseImporter(only_rules(root, allow, group), DEPLOYMENT, LEASES).run("test")
        self.assertEqual(action(bundle, 20, 1), "deny")
        self.assertEqual(action(bundle, 40, 1), "deny")
        self.assertEqual(vlan_rules(bundle.policy)[0], (20, 1, "any", (), "deny"))
        self.assertEqual(report.unsupported, [])

    def test_source_is_limited_to_the_entry_interface(self):
        wrong = rule("lan source on the IoT tab", "opt1", source="<network>lan</network>")
        local = rule("iot", "opt1", source="<network>opt1</network>", destination="<network>opt2</network>")
        bundle, report = run(only_rules(sample(), wrong, local))
        self.assertEqual(vlan_rules(bundle.policy), [(20, 30, "any", (), "allow")])
        self.assertTrue(any("no traffic forwarded" in s["reason"] for s in report.skipped_rules))

    def test_negation_supernets_and_port_aliases(self):
        negated = rule("iot to everything but lan", "opt1", source="<network>opt1</network>",
                       destination="<network>lan</network><not/>")
        private = rule("guests to private web", "opt3", destination="<address>RFC1918</address><port>WebPorts</port>",
                       protocol="tcp/udp")
        bundle, report = run(only_rules(sample(), negated, private))
        rules = vlan_rules(bundle.policy)
        self.assertEqual(rules[:2], [(20, 30, "any", (), "allow"), (20, 40, "any", (), "allow")])
        web = (80, 443, 8000, 8001, 8002)
        self.assertEqual(rules[2:], [(40, d, p, web, "allow") for p in ("tcp", "udp") for d in (1, 20, 30)])
        self.assertEqual(report.unsupported, [])

    def test_unsupported_constructs_are_reported_not_guessed(self):
        base = dict(source="<network>opt1</network>", destination="<network>lan</network>")
        cases = [
            (rule("sched", "opt1", extra="<sched>Weekdays</sched>", **base), "scheduled"),
            (rule("tag", "opt1", extra="<tagged>voip</tagged>", **base), "tag matching"),
            (rule("os", "opt1", extra="<os>Windows</os>", **base), "operating-system"),
            (rule("sport", "opt1", source="<network>opt1</network><port>5000</port>", protocol="tcp"), "source port"),
            (rule("stateless", "opt1", extra="<statetype>none</statetype>", **base), "stateless"),
            (rule("ports on any", "opt1", destination="<any/><port>80</port>"), "require a TCP/UDP"),
            (rule("huge", "opt1", destination="<any/><port>1-2000</port>", protocol="tcp"), "more than 1024"),
            (rule("fqdn", "opt1", destination="<address>nas.home.arpa</address>"), "hostnames"),
            (rule("unknown host", "opt1", destination="<address>192.168.1.77</address>"), "not a modeled host"),
            (rule("partial", "opt1", destination="<address>192.168.1.0/25</address>"), "only part"),
            (rule("not host", "opt1", destination="<address>NAS</address><not/>"), "negated"),
            (rule("port alias as address", "opt1", destination="<address>WebPorts</address>"), "type 'port'"),
            (rule("odd protocol", "opt1", protocol="carrier-pigeon", **base), "is not modeled"),
            (rule("no such interface", "opt9", **base), "not an interface"),
        ]
        _, report = run(only_rules(sample(), *(xml for xml, _ in cases)))
        self.assertEqual(len(report.unsupported), len(cases), report.unsupported)
        for (_, text), message in zip(cases, report.unsupported):
            self.assertIn(text, message)
        self.assertEqual(report.rules, [])

    def test_host_rule_after_opposite_network_rule_is_refused(self):
        block = rule("block iot to lan", "opt1", "block", source="<network>opt1</network>", destination="<network>lan</network>")
        late = rule("allow iot to NAS", "opt1", source="<network>opt1</network>",
                    destination="<address>NAS</address><port>8000</port>", protocol="tcp")
        _, report = run(only_rules(sample(), block, late))
        self.assertTrue(any("cannot be expressed" in item for item in report.unsupported))


class TopologyAndHostTests(unittest.TestCase):
    def test_second_router_port_gets_its_own_switch_and_vlan_id(self):
        root = sample()
        root.find("interfaces").append(ET.fromstring(
            "<opt6><enable/><if>vtnet2</if><descr>LAB</descr><ipaddr>10.20.0.1</ipaddr><subnet>24</subnet></opt6>"))
        deployment = dict(DEPLOYMENT, hosts=[{"name": "bench", "ip": "10.20.0.5", "services": [{"protocol": "tcp", "port": 22}]}])
        bundle, report = PfSenseImporter(root, deployment, LEASES).run("test")
        lab = next(n for n in report.networks if n["name"] == "LAB")
        self.assertEqual((lab["vlan"], lab["port"], lab["tagged"]), (2, "vtnet2", False))
        self.assertEqual([d["node"] for d in report.devices], ["fw", "lansw", "vtnet2"])
        links = {(l["node1"], l["node2"]): l for l in bundle.links["links"]}
        self.assertEqual(links[("fw", "vtnet2")]["node1_interface"], "fw-eth1")
        self.assertEqual(links[("fw", "vtnet2")]["node2_switch_port"], {"mode": "trunk", "allowed_vlans": [2]})
        self.assertEqual(links[("bench", "vtnet2")]["node2_switch_port"], {"mode": "access", "vlan": 2})
        self.assertEqual(next(h for h in report.hosts if h["node"] == "bench")["services"][0]["port"], 22)
        chosen, _ = PfSenseImporter(copy.deepcopy(root), dict(deployment, vlan_ids={"LAB": 99, "lan": 10}), LEASES).run("test")
        self.assertEqual(chosen.links["links"][0]["node2_switch_port"]["allowed_vlans"], [10, 20, 30, 40])
        with self.assertRaisesRegex(ParseError, "VLAN id from 1 to 4094"):
            PfSenseImporter(copy.deepcopy(root), dict(deployment, vlan_ids={"LAB": 5000}), LEASES).run("test")

    def test_client_selection_and_declared_hosts(self):
        deployment = {"clients": ["nas", "192.168.20.11"], "services": {},
                      "hosts": [{"name": "printer", "ip": "192.168.1.40"}, {"name": "far", "ip": "172.16.5.5"}]}
        _, report = run(deployment=deployment)
        self.assertEqual({h["node"] for h in report.hosts}, {"NAS", "TV", "printer"})
        self.assertTrue(any(c["label"] == "far" and "no modeled network" in c["reason"] for c in report.skipped_clients))
        with self.assertRaisesRegex(ParseError, "name and an ip"):
            run(deployment={"hosts": [{"name": "x"}]})

    def test_lease_formats(self):
        isc = parse_leases((SAMPLE / "dhcpd.leases").read_text())
        self.assertEqual({(l["ip"], l["hostname"]) for l in isc},
                         {("192.168.20.10", "thermostat"), ("192.168.40.10", "guest-phone"), ("192.168.20.11", "tv")})
        kea = parse_leases("address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context\n"
                           "192.168.20.10,BB:00:00:00:00:05,,7200,1,1,0,0,thermostat.,0,\n"
                           "192.168.40.11,bb:00:00:00:00:0c,,7200,1,1,0,0,old,2,\n")
        self.assertEqual(kea, [{"ip": "192.168.20.10", "mac": "bb:00:00:00:00:05", "hostname": "thermostat"}])
        _, report = run(leases=kea)
        self.assertIn("thermostat", {h["node"] for h in report.hosts})
        self.assertNotIn("guest-phon", {h["node"] for h in report.hosts})

    def test_structural_errors_raise(self):
        with self.assertRaisesRegex(ParseError, "OPNsense"):
            parse_xml("<opnsense><interfaces/></opnsense>")
        with self.assertRaisesRegex(ParseError, "not <pfsense>"):
            parse_xml("<config/>")
        with self.assertRaisesRegex(ParseError, "DTD"):
            parse_xml('<!DOCTYPE x [<!ENTITY a "b">]><pfsense><interfaces/></pfsense>')
        with self.assertRaisesRegex(ParseError, "well-formed"):
            parse_xml("<pfsense>")
        with self.assertRaisesRegex(ParseError, "no <interfaces>"):
            parse_xml("<pfsense><encrypted/></pfsense>")
        root = sample()
        for key in ("opt1", "opt2", "opt3"):
            root.find("interfaces").remove(root.find(f"interfaces/{key}"))
        with self.assertRaisesRegex(ParseError, "at least two"):
            run(root)
        with self.assertRaisesRegex(ParseError, "no host could be modeled"):
            run(deployment={"clients": ["nobody"]})
        bridged = sample()
        bridged.find("interfaces/opt3/if").text = "bridge0"
        _, report = run(bridged)
        self.assertTrue(any("bridged" in item for item in report.unsupported))

    def test_protocol_service_skips(self):
        root = sample()
        root.find("igmpproxy/igmpentry/ifname").text = "wan"
        root.find("installedpackages/miniupnpd/config/permuser1").text = "allow 1024-65535 192.168.20.11/32 1024-65535"
        root.find("installedpackages/avahi/config/denyinterfaces").text = "wan,opt1,opt2,opt3"
        root.find("system").append(ET.Element("disablenatreflection"))
        bundle, report = run(root)
        self.assertNotIn("protocol_services", bundle.network)
        reasons = {s["service"]: s["reason"] for s in report.protocol_services["skipped"]}
        self.assertEqual(set(reasons), {"upnp", "igmp_proxy", "mdns_reflector"})
        self.assertIn("not exactly one modeled network", reasons["upnp"])
        self.assertIn("upstream interface 'wan'", reasons["igmp_proxy"])


class DownstreamAndCliTests(unittest.TestCase):
    def test_bundle_plans_labels_and_generates_protocol_mutations(self):
        with tempfile.TemporaryDirectory() as tmp:
            bundle, report = parse_config(SAMPLE, DEPLOYMENT)
            folder = Path(tmp) / "bundle"
            write_import(bundle, report, folder)
            loaded = ConfigBundle.load(folder)
            self.assertEqual(loaded.baseline_hash(), report.baseline_hash)
            plan = planning_v2.make_plan(folder)
            self.assertEqual({s["vlan"] for s in plan["sources"]}, {1, 20, 30, 40})
            self.assertEqual(sum(len(t["tcp_ports"]) for t in plan["targets"]), 4)
            mutations = PermutationEngine(loaded).generate(max_per_rule=2).mutations
            classes = {m.rule for m in mutations}
            protocol = {c for c in classes if c.split("_")[0] in ("MDNS", "UPNP", "IGMP", "NAT", "HAIRPIN")}
            self.assertGreaterEqual(len(protocol), 4, sorted(classes))
            labels = label_manifest(loaded, plan, mutations)
            self.assertEqual([label.errors for label in labels if label.errors], [])
            self.assertTrue(any(label.observability == "observable" for label in labels))

    def cli(self, *args):
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            return cli.main(list(map(str, args))), out.getvalue()

    def test_detect_and_import_commands(self):
        self.assertEqual(detect_format(SAMPLE), "pfsense")
        self.assertEqual(detect_format(SAMPLE / "config.xml"), "pfsense")
        self.assertEqual(detect_format(UNIFI / "classic"), "unifi")
        self.assertEqual(self.cli("detect", SAMPLE), (0, "pfsense\n"))
        self.assertEqual(self.cli("formats")[0], 0)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.cli("detect", tmp)[0], 2)
            out = Path(tmp) / "site"
            code, _ = self.cli("import", SAMPLE / "config.xml", "--deployment", SAMPLE / "deployment.json", "-o", out)
            self.assertEqual(code, 0)
            self.assertEqual({p.name for p in out.iterdir()}, {"network.json", "links.json", "policies.json", "import_report.json"})
            report = json.loads((out / "import_report.json").read_text())
            self.assertEqual((report["format"], report["bundle_written"], len(report["hosts"])), ("pfsense", True, 5))
            self.assertEqual(self.cli("import", SAMPLE, "-o", out)[0], 2, "an existing output directory is preserved")
            auto = Path(tmp) / "unifi"
            self.assertEqual(self.cli("import", UNIFI / "classic", "--deployment", UNIFI / "deployment.json", "-o", auto)[0], 0)
            self.assertEqual(json.loads((auto / "import_report.json").read_text())["format"], "unifi")
            wrong = Path(tmp) / "wrong"
            self.assertEqual(self.cli("import", SAMPLE, "--format", "unifi", "-o", wrong)[0], 2)

    def test_partial_import_is_refused_unless_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = sample()
            add_rule(root, rule("sched", "opt1", extra="<sched>Weekdays</sched>"))
            source = Path(tmp) / "config.xml"
            source.write_text(ET.tostring(root, encoding="unicode"))
            refused, allowed = Path(tmp) / "refused", Path(tmp) / "allowed"
            self.assertEqual(self.cli("import", source, "--deployment", SAMPLE / "deployment.json", "-o", refused)[0], 2)
            self.assertEqual({p.name for p in refused.iterdir()}, {"import_report.json"})
            self.assertFalse(json.loads((refused / "import_report.json").read_text())["bundle_written"])
            code, _ = self.cli("import", source, "--deployment", SAMPLE / "deployment.json", "-o", allowed, "--allow-partial")
            self.assertEqual(code, 1)
            self.assertTrue((allowed / "policies.json").is_file())
            unifi_keys = Path(tmp) / "keys"
            deployment = Path(tmp) / "deployment.json"
            deployment.write_text(json.dumps({"hosts": [{"name": "x", "ip": "192.168.1.9"}]}))
            self.assertEqual(self.cli("import", UNIFI / "classic", "--deployment", deployment, "-o", unifi_keys)[0], 2)


if __name__ == "__main__":
    unittest.main()
