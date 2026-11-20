"""UniFi export import: topology, clients, classic and zone-based policies, refusals.

The synthetic sample exports under examples/unifi-sample-export follow the
UniFi Network API data model. Variants are built in memory so that each
unsupported construct is exercised without extra fixture files. Nothing here
talks to a controller; fidelity to a live export still needs a real one.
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

from permutation_engine import ConfigBundle, PermutationEngine
from verifier import __main__ as cli
from verifier.labels import label_manifest
from parsers.unifi import Device, ImportError_, UnifiImporter, import_unifi, load_export, write_import

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "examples" / "unifi-sample-export"
DEPLOYMENT = json.loads((SAMPLE / "deployment.json").read_text())
_SPEC = importlib.util.spec_from_file_location("planning_v2_for_unifi", ROOT / "batch config" / "planning_v2.py")
planning_v2 = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(planning_v2)


def export(variant: str) -> dict:
    return load_export(SAMPLE / variant)[0]


def run(data: dict, deployment: dict | None = None):
    return UnifiImporter(data, DEPLOYMENT if deployment is None else deployment).run("test")


def vlan_rules(policy: dict) -> list[tuple]:
    return [(r["source_vlan"], r["destination_vlan"], r["protocol"], tuple(r.get("ports", [])), r["action"])
            for r in policy.get("vlan_policies", [])]


def host_rules(policy: dict) -> set[tuple]:
    return {(r["source"], r["destination"], r["protocol"], tuple(r.get("ports", [])), r["action"])
            for r in policy.get("policies", [])}


def decision(report, source, source_vlan, destination, port):
    rows = [d for d in report.decisions if d["source"] == source and d["source_vlan"] == source_vlan
            and d["destination"] == destination and d["port"] == port]
    assert len(rows) == 1, rows
    return rows[0]["action"]


def classic_rule(index, name, **extra):
    row = {"_id": f"t-{index}", "ruleset": "LAN_IN", "rule_index": index, "name": name, "enabled": True,
           "action": "drop", "protocol": "all", "src_networkconf_id": "", "src_networkconf_type": "NETv4",
           "dst_networkconf_id": "", "dst_networkconf_type": "NETv4", "dst_port": ""}
    row.update(extra)
    return row


class ClassicImportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle, cls.report = run(export("classic"))

    def test_networks_devices_and_links(self):
        self.assertEqual(self.report.firewall_model, "classic")
        self.assertEqual([(n["name"], n["vlan"], n["kind"], n["isolated"]) for n in self.report.networks],
                         [("Default", 1, "lan", False), ("IoT", 20, "lan", False), ("Cameras", 30, "lan", True),
                          ("Guest", 40, "guest", False)])
        self.assertEqual({n["name"] for n in self.report.skipped_networks}, {"WAN", "Printers"})
        self.assertEqual({d["node"] for d in self.report.devices if d["role"] != "ap"} | {"ap1"},
                         {"udm", "office", "garage", "ap1"})
        self.assertEqual([d["name"] for d in self.report.skipped_devices], ["Shed AP"])
        links = {(l["node1"], l["node2"]): l for l in self.bundle.links["links"]}
        self.assertEqual(links[("garage", "office")]["node1_switch_port"], {"mode": "trunk", "allowed_vlans": [1, 20, 30]})
        self.assertEqual(links[("ap1", "office")]["node2_port"], 10, "LLDP fallback located the access point uplink")
        router = links[("udm", "udm-sw")]
        self.assertEqual([entry["vlan"] for entry in router["node1_vlan_interfaces"]], [1, 20, 30, 40])
        self.assertEqual(router["node1_vlan_interfaces"][0]["ip"], "192.168.1.1/24")
        self.assertEqual(self.bundle.baseline_hash(), self.report.baseline_hash)

    def test_clients_become_hosts_or_are_skipped_with_reasons(self):
        hosts = {h["node"]: h for h in self.report.hosts}
        self.assertEqual(set(hosts), {"NAS", "Laptop", "camera1", "camera2", "thermostat", "TV", "guest-phon"})
        self.assertEqual((hosts["NAS"]["attached_to"], hosts["NAS"]["port"], hosts["NAS"]["vlan"]), ("office", 3, 1))
        self.assertEqual((hosts["Laptop"]["attached_to"], hosts["Laptop"]["port"]), ("udm-sw", 2))
        self.assertEqual((hosts["thermostat"]["attached_to"], hosts["thermostat"]["vlan"]), ("ap1", 20))
        self.assertEqual([s["port"] for s in hosts["NAS"]["services"]], [8000, 445])
        self.assertEqual(hosts["camera2"]["ip"], "192.168.30.11/24")
        reasons = {c["label"]: c["reason"] for c in self.report.skipped_clients}
        self.assertIn("disabled", reasons["printer"])
        self.assertIn("no IPv4 address", reasons["mystery"])
        self.assertIn("already used", reasons["behind-unmanaged"])
        self.assertIn("without a switch port", reasons["server"])
        nas = next(n for n in self.bundle.network["nodes"] if n["name"] == "NAS")
        self.assertEqual(nas["default_route"], "via 192.168.1.1")

    def test_classic_rules_keep_order_and_scope(self):
        policy = self.bundle.policy
        self.assertEqual(policy["inter_vlan_default_action"], "allow")
        self.assertEqual(vlan_rules(policy), [
            (20, 1, "any", (), "deny"), (30, 1, "any", (), "deny"), (1, 30, "any", (), "allow"),
            (1, 20, "tcp", (8080,), "allow"), (30, 20, "tcp", (8080,), "allow"),
            (30, 1, "any", (), "deny"), (30, 20, "any", (), "deny"), (30, 40, "any", (), "deny"),
            (40, 1, "any", (), "deny"), (40, 20, "any", (), "deny"), (40, 30, "any", (), "deny"),
            (40, 20, "any", (), "allow")])
        rules = host_rules(policy)
        self.assertIn(("thermostat", "NAS", "tcp", (8000,), "allow"), rules)
        self.assertIn(("TV", "NAS", "tcp", (8000,), "allow"), rules)
        self.assertIn(("guest-phon", "NAS", "tcp", (445,), "allow"), rules)
        self.assertIn(("camera1", "Laptop", "udp", (80, 443, 8000, 8001, 8002), "allow"), rules)
        self.assertEqual(len(rules), 11)
        skipped = {s["origin"].split(" ")[1]: s["reason"] for s in self.report.skipped_rules}
        self.assertEqual(set(skipped), {"LAN_OUT", "LAN_LOCAL", "WAN_IN", "LAN_IN"})
        reasons = " | ".join(s["reason"] for s in self.report.skipped_rules)
        for text in ("disabled", "non-NEW", "never matches", "outside inter-VLAN"):
            self.assertIn(text, reasons)
        self.assertEqual(self.report.unsupported, [])
        self.assertTrue(all(r["origin"] for r in self.report.rules))

    def test_decisions_follow_unifi_semantics(self):
        self.assertEqual(decision(self.report, "observer", 20, "NAS", 8000), "deny")
        self.assertEqual(decision(self.report, "TV", 20, "NAS", 8000), "allow")
        self.assertEqual(decision(self.report, "TV", 20, "NAS", 445), "deny")
        self.assertEqual(decision(self.report, "camera1", 30, "NAS", 8000), "allow")
        self.assertEqual(decision(self.report, "observer", 30, "NAS", 8000), "deny")
        self.assertEqual(decision(self.report, "observer", 1, "camera1", 554), "allow")
        self.assertEqual(decision(self.report, "observer", 30, "TV", 8080), "allow")
        self.assertEqual(decision(self.report, "guest-phon", 40, "NAS", 445), "allow")
        self.assertEqual(decision(self.report, "guest-phon", 40, "NAS", 8000), "deny")
        self.assertEqual(decision(self.report, "observer", 40, "TV", 8080), "deny")


class ZoneBasedImportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle, cls.report = run(export("zone-based"))

    def test_zone_policies_map_in_index_order_with_block_default(self):
        policy = self.bundle.policy
        self.assertEqual(self.report.firewall_model, "zone_based")
        self.assertEqual(policy["inter_vlan_default_action"], "deny")
        self.assertEqual(vlan_rules(policy), [
            (20, 1, "any", (), "deny"), (30, 1, "any", (), "deny"), (30, 20, "any", (), "deny"),
            (40, 1, "any", (), "deny"), (40, 20, "any", (), "deny"), (40, 30, "any", (), "deny"),
            (1, 20, "any", (), "allow"), (1, 30, "any", (), "allow"), (20, 1, "any", (), "allow"),
            (20, 30, "any", (), "allow"), (30, 1, "any", (), "allow"), (30, 20, "any", (), "allow")])
        self.assertEqual(host_rules(policy), {("thermostat", "NAS", "tcp", (8000,), "allow"),
                                              ("TV", "NAS", "tcp", (8000,), "allow"),
                                              ("guest-phon", "NAS", "tcp", (445,), "allow")})
        reasons = " | ".join(s["reason"] for s in self.report.skipped_rules)
        for text in ("non-NEW", "disabled", "'External'", "'Gateway'"):
            self.assertIn(text, reasons)
        self.assertEqual(self.report.unsupported, [])
        self.assertEqual(decision(self.report, "observer", 1, "camera1", 554), "allow")
        self.assertEqual(decision(self.report, "observer", 30, "TV", 8080), "deny")
        self.assertEqual(decision(self.report, "camera1", 30, "NAS", 8000), "deny")
        self.assertEqual(decision(self.report, "TV", 20, "NAS", 8000), "allow")
        self.assertEqual(decision(self.report, "observer", 40, "NAS", 8000), "deny")

    def test_zone_based_unsupported_constructs_are_reported(self):
        data = export("zone-based")
        policies = data["firewall_policy"]
        scheduled = copy.deepcopy(policies[1])
        scheduled.update(_id="s", index=10500, name="Weekend block", schedule={"mode": "EVERY_WEEK"})
        client = copy.deepcopy(policies[1])
        client.update(_id="c", index=10501, name="Client block")
        client["source"] = {"zone_id": "z-internal", "matching_target": "CLIENT", "client_macs": ["bb:00:00:00:00:06"]}
        opposite = copy.deepcopy(policies[1])
        opposite.update(_id="o", index=10502, name="Not IoT")
        opposite["source"] = dict(opposite["source"], match_opposite_networks=True)
        source_port = copy.deepcopy(policies[1])
        source_port.update(_id="p", index=10503, name="Source port")
        source_port["source"] = dict(source_port["source"], port_matching_type="SPECIFIC", port="5000")
        data["firewall_policy"] = policies + [scheduled, client, opposite, source_port]
        _, report = run(data)
        joined = " | ".join(report.unsupported)
        for text in ("scheduled", "CLIENT", "match opposite", "source port"):
            self.assertIn(text, joined)
        self.assertEqual(len(report.unsupported), 4)


class ImportedBundleDownstreamTests(unittest.TestCase):
    def test_plan_generate_and_label_both_variants(self):
        for variant in ("classic", "zone-based"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                bundle, report = import_unifi(SAMPLE / variant, DEPLOYMENT)
                folder = Path(tmp) / "bundle"
                write_import(bundle, report, folder)
                self.assertTrue((folder / "import_report.json").is_file())
                loaded = ConfigBundle.load(folder)
                self.assertEqual(loaded.baseline_hash(), report.baseline_hash)
                plan = planning_v2.make_plan(folder)
                self.assertEqual({s["vlan"] for s in plan["sources"]}, {1, 20, 30, 40})
                self.assertEqual(sum(len(t["tcp_ports"]) for t in plan["targets"]), 4)
                engine = PermutationEngine(loaded)
                labels = label_manifest(loaded, plan, engine.generate(max_per_rule=2).mutations)
                self.assertTrue(labels)
                self.assertEqual([label.errors for label in labels if label.errors], [])
                self.assertTrue(any(label.observability == "observable" for label in labels))


class RefusalTests(unittest.TestCase):
    def test_egress_rule_and_ordering_conflict_are_unsupported(self):
        data = export("classic")
        egress = next(r for r in data["firewallrule"] if r["ruleset"] == "LAN_OUT")
        egress["enabled"] = True
        data["firewallrule"].append(classic_rule(1999, "Block IoT first", src_networkconf_id="n-iot", dst_networkconf_id="n-default"))
        _, report = run(data)
        joined = " | ".join(report.unsupported)
        self.assertIn("egress rulesets", joined)
        self.assertIn("cannot be expressed", joined)
        self.assertIn("Allow IoT to NAS web", joined)

    def test_field_level_unsupported_constructs(self):
        data = export("classic")
        data["firewallrule"] = [
            classic_rule(2100, "Source port", protocol="tcp", src_port="1024"),
            classic_rule(2101, "Odd protocol", protocol="esp"),
            classic_rule(2102, "Huge range", protocol="tcp", dst_port="1-2000", dst_networkconf_id="n-iot"),
            classic_rule(2103, "Missing group", src_firewallgroup_ids=["fg-missing"]),
            classic_rule(2104, "Unknown host", dst_networkconf_type="ADDRv4", dst_address="192.168.1.77"),
            classic_rule(2105, "Ports on any", dst_port="80", dst_networkconf_id="n-iot"),
            classic_rule(2106, "Both ports", protocol="tcp", dst_port="80", dst_firewallgroup_ids=["fg-web"]),
            classic_rule(2107, "IPsec", ipsec="match-ipsec"),
        ]
        _, report = run(data)
        self.assertEqual(len(report.unsupported), 7, report.unsupported)
        # A rule for a protocol that carries no TCP/UDP/ICMP cannot change a modeled decision.
        self.assertTrue(any("'esp'" in s["reason"] and "Odd protocol" in s["origin"] for s in report.skipped_rules))
        self.assertFalse([r for r in report.rules if r["origin"].startswith("firewallrule")])

    def test_structural_errors_raise(self):
        data = export("classic")
        no_gateway = copy.deepcopy(data)
        no_gateway["device"] = [d for d in no_gateway["device"] if d["type"] != "udm"]
        with self.assertRaisesRegex(ImportError_, "exactly one gateway"):
            run(no_gateway)
        two_networks = copy.deepcopy(data)
        two_networks["networkconf"] = two_networks["networkconf"][:1]
        with self.assertRaisesRegex(ImportError_, "at least two"):
            run(two_networks)
        bad_services = {"services": {"NAS": [{"protocol": "icmp", "port": 1}]}}
        with self.assertRaisesRegex(ImportError_, "protocol tcp/udp"):
            run(data, bad_services)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "networkconf.json").write_text("[]")
            with self.assertRaisesRegex(ImportError_, "device.json"):
                load_export(tmp)

    def test_overlapping_or_duplicate_vlans_are_unsupported_not_guessed(self):
        data = export("classic")
        data["networkconf"].append({"_id": "n-dup", "name": "Dup", "purpose": "corporate", "enabled": True,
                                    "vlan_enabled": True, "vlan": 20, "ip_subnet": "192.168.60.1/24"})
        data["networkconf"].append({"_id": "n-overlap", "name": "Overlap", "purpose": "corporate", "enabled": True,
                                    "vlan_enabled": True, "vlan": 61, "ip_subnet": "192.168.1.129/25"})
        _, report = run(data)
        joined = " | ".join(report.unsupported)
        self.assertIn("both map to VLAN 20", joined)
        self.assertIn("overlapping subnets", joined)


class DeploymentAndNamingTests(unittest.TestCase):
    def test_client_selection_names_and_reserved_prefixes(self):
        data = export("classic")
        sta = next(r for r in data["sta"] if r.get("name") == "TV")
        sta["name"] = "scan10"
        digit = next(r for r in data["sta"] if r.get("name") == "Laptop")
        digit["name"] = "3dprinter"
        deployment = {"clients": ["nas", "bb:00:00:00:00:06", "192.168.1.20"], "services": {}, "names": {"NAS": "storage"}}
        bundle, report = run(data, deployment)
        nodes = {h["node"] for h in report.hosts}
        self.assertEqual(nodes, {"storage", "uscan10", "n3dprinter"})
        self.assertFalse(any(node.lower().startswith("scan") for node in nodes))
        self.assertTrue(all(len(node) <= 10 for node in nodes))
        devices = {d["role"]: d["node"] for d in report.devices}
        self.assertEqual(devices["gateway"], "Dream")
        self.assertLessEqual(max(len(d["node"]) for d in report.devices), 8)
        for link in bundle.links["links"]:
            for end in ("node1", "node2"):
                self.assertLessEqual(len(link[f"{end}_interface"]), 15, link)

    def test_port_profile_variants(self):
        data = export("classic")
        data["portconf"] += [
            {"_id": "pc-old", "name": "Old customize", "forward": "customize", "native_networkconf_id": "n-default",
             "tagged_networkconf_ids": ["n-iot"]},
            {"_id": "pc-blockall", "name": "Block all", "forward": "customize", "native_networkconf_id": "n-cam",
             "tagged_vlan_mgmt": "block_all"},
            {"_id": "pc-auto", "name": "Auto", "forward": "customize", "native_networkconf_id": "n-default",
             "tagged_vlan_mgmt": "auto"},
        ]
        importer = UnifiImporter(data, DEPLOYMENT)
        importer.map_networks()
        importer.map_devices()
        device = Device("x", "cc:00:00:00:00:01", "Test", "test", "switch", {"port_overrides": [
            {"port_idx": 1, "portconf_id": "pc-old"}, {"port_idx": 2, "portconf_id": "pc-blockall"},
            {"port_idx": 3, "portconf_id": "pc-auto"}, {"port_idx": 4, "portconf_id": "pc-gone"}], "port_table": []})
        self.assertEqual(importer._switch_port(device, 1, "p1"), {"mode": "trunk", "allowed_vlans": [1, 20]})
        self.assertEqual(importer._switch_port(device, 2, "p2"), {"mode": "access", "vlan": 30})
        self.assertEqual(importer._switch_port(device, 3, "p3"), {"mode": "trunk", "allowed_vlans": [1, 20, 30, 40]})
        self.assertEqual(importer._switch_port(device, 4, "p4"), {"mode": "trunk", "allowed_vlans": [1, 20, 30, 40]})
        self.assertEqual(importer._switch_port(device, 5, "p5"), {"mode": "trunk", "allowed_vlans": [1, 20, 30, 40]})
        self.assertTrue(any("pc-gone" in w for w in importer.report.warnings))

    def test_direct_port_settings_preserve_native_only_links(self):
        importer = UnifiImporter(export("zone-based"), DEPLOYMENT)
        importer.map_networks()
        device = Device("x", "cc:00:00:00:00:01", "Test", "test", "switch",
                        {"port_overrides": [{"port_idx": 2, "native_networkconf_id": "n-cam",
                                             "tagged_vlan_mgmt": "block_all"}]})
        self.assertEqual(importer._switch_port(device, 2, "p2"), {"mode": "access", "vlan": 30})


class TopologyAttachmentTests(unittest.TestCase):
    def test_gateway_model_can_be_an_ap_with_a_mesh_child(self):
        data = export("zone-based")
        access_point = next(row for row in data["device"] if row.get("name") == "Living Room AP")
        access_point.update({"type": "udm", "is_access_point": True})
        data["device"].append({
            "mac": "cc:00:00:00:00:01", "name": "Mesh AP", "type": "uap",
            "uplink": {"uplink_mac": access_point["mac"], "type": "wireless"},
        })
        data["device"].append({
            "mac": "cc:00:00:00:00:02", "name": "Unknown wired port", "type": "uap",
            "uplink": {"uplink_mac": access_point["mac"], "type": "wire"},
        })
        bundle, report = run(data)
        self.assertEqual([d["unifi_name"] for d in report.devices if d["role"] == "gateway"], ["Dream Machine"])
        mesh_link = next(link for link in bundle.links["links"] if link["node1"] == "Mesh-AP")
        self.assertEqual(mesh_link["node2"], "ap1")
        self.assertGreaterEqual(mesh_link["node2_port"], 0)
        self.assertIn("Unknown wired port", {d["name"] for d in report.skipped_devices})
        self.assertTrue(any("wireless uplink" in warning for warning in report.warnings))

    def test_virtual_client_uses_its_confirmed_parent_client_port(self):
        data = export("zone-based")
        parent = next(row for row in data["sta"] if row.get("name") == "NAS")
        guest = {"mac": "cc:00:00:00:00:01", "name": "VM", "ip": "192.168.20.222", "network_id": "n-iot",
                 "is_wired": True, "sw_mac": parent["mac"], "last_uplink_mac": parent["mac"],
                 "last_uplink_remote_port": parent["sw_port"]}
        unmatched = {**guest, "mac": "cc:00:00:00:00:02", "name": "Unknown VM", "ip": "192.168.20.223",
                     "last_uplink_remote_port": parent["sw_port"] + 1}
        data["sta"].extend((guest, unmatched))
        bundle, report = run(data)
        hosts = {h["source_name"]: h for h in report.hosts}
        same_bridge = hosts["NAS"]["attached_to"]
        self.assertEqual(hosts["VM"]["attached_to"], same_bridge)
        self.assertEqual(hosts["VM"]["vlan"], 20)
        uplink = next(link for link in bundle.links["links"] if link["node1"] == same_bridge)
        self.assertEqual((uplink["node2"], uplink["node2_port"]), ("office", 3))
        self.assertIn("Unknown VM", {c["label"] for c in report.skipped_clients})


class CliTests(unittest.TestCase):
    def cli(self, *args):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return cli.main(["import-unifi", *map(str, args)])

    def test_complete_import_writes_bundle_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "site"
            self.assertEqual(self.cli(SAMPLE / "classic", "--deployment", SAMPLE / "deployment.json", "-o", out), 0)
            self.assertEqual({p.name for p in out.iterdir()}, {"network.json", "links.json", "policies.json", "import_report.json"})
            report = json.loads((out / "import_report.json").read_text())
            self.assertTrue(report["bundle_written"])
            self.assertEqual(report["format_version"], 2)
            self.assertEqual(report["format"], "unifi")
            self.assertEqual(self.cli(SAMPLE / "classic", "-o", out), 2)

    def test_partial_import_is_refused_unless_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "export"
            source.mkdir()
            for path in (SAMPLE / "classic").iterdir():
                (source / path.name).write_text(path.read_text())
            rules = json.loads((source / "firewallrule.json").read_text())
            rules["data"].append(classic_rule(2200, "Source port", protocol="tcp", src_port="1024"))
            (source / "firewallrule.json").write_text(json.dumps(rules))
            refused = Path(tmp) / "refused"
            self.assertEqual(self.cli(source, "--deployment", SAMPLE / "deployment.json", "-o", refused), 2)
            self.assertEqual({p.name for p in refused.iterdir()}, {"import_report.json"})
            report = json.loads((refused / "import_report.json").read_text())
            self.assertFalse(report["bundle_written"])
            self.assertTrue(any("not written" in w for w in report["warnings"]))
            allowed = Path(tmp) / "allowed"
            self.assertEqual(self.cli(source, "--deployment", SAMPLE / "deployment.json", "-o", allowed, "--allow-partial"), 1)
            self.assertTrue((allowed / "policies.json").is_file())

    def test_bad_deployment_and_missing_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            deployment = Path(tmp) / "deployment.json"
            deployment.write_text(json.dumps({"unexpected": 1}))
            self.assertEqual(self.cli(SAMPLE / "classic", "--deployment", deployment, "-o", Path(tmp) / "a"), 2)
            self.assertEqual(self.cli(Path(tmp) / "missing", "-o", Path(tmp) / "b"), 2)


if __name__ == "__main__":
    unittest.main()
