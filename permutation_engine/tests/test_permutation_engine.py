from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from permutation_engine import (ConfigBundle, ConfigValidationError, PermutationEngine,
                                SemanticModel, validate_bundle)
from permutation_engine.engine import GenerationResult


ROOT = Path(__file__).resolve().parents[2]


class PermutationEngineTests(unittest.TestCase):
    def test_repository_configs_generate_valid_mutations(self):
        for name in ("small network", "medium network", "large network"):
            with self.subTest(name=name):
                engine = PermutationEngine.from_directory(ROOT / "config" / name)
                result = engine.generate(max_per_rule=4)
                self.assertGreater(len(result.mutations), 0)
                self.assertTrue(
                    any(mutation.rule == "ACCESS_VLAN_REASSIGN" for mutation in result.mutations)
                )
                self.assertTrue(
                    any(mutation.rule == "POLICY_ACTION_FLIP" for mutation in result.mutations)
                )
                for mutation in result.mutations:
                    mutated = engine.apply(mutation)
                    validate_bundle(mutated)

    def test_baseline_is_not_modified(self):
        engine = PermutationEngine.from_directory(ROOT / "config" / "medium network")
        original = engine.baseline.baseline_hash()
        result = engine.generate(
            ["ACCESS_VLAN_REASSIGN", "DEFAULT_ACTION_FLIP"],
            max_per_rule=2,
        )
        for mutation in result.mutations:
            engine.apply(mutation)
        self.assertEqual(engine.baseline.baseline_hash(), original)

    def test_manifest_round_trip_and_apply(self):
        engine = PermutationEngine.from_directory(ROOT / "config" / "small network")
        result = engine.generate(["ACCESS_VLAN_REASSIGN"], max_per_rule=1)
        self.assertEqual(len(result.mutations), 1)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            result.write(path)
            loaded = GenerationResult.load(path)
            self.assertEqual(loaded.to_dict(), result.to_dict())
            mutated = engine.apply(loaded.mutations[0])
            validate_bundle(mutated)

    def test_semantic_discovery_does_not_depend_on_example_names_or_vlan_ids(self):
        bundle = ConfigBundle(
            network={
                "name": "arbitrary-test-network",
                "nodes": [
                    {
                        "name": "alpha",
                        "type": "host",
                        "ip": "10.17.0.10/24",
                        "default_route": "via 10.17.0.1",
                        "services": [],
                    },
                    {
                        "name": "omega",
                        "type": "host",
                        "ip": "10.216.0.20/24",
                        "default_route": "via 10.216.0.1",
                        "services": [
                            {"name": "test", "protocol": "tcp", "port": 8443}
                        ],
                    },
                    {"name": "edge", "type": "router"},
                    {"name": "fabric", "type": "switch"},
                ],
            },
            links={
                "links": [
                    {
                        "node1": "alpha",
                        "node2": "fabric",
                        "node1_port": 0,
                        "node1_interface": "alpha-eth0",
                        "node2_port": 1,
                        "node2_interface": "fabric-eth1",
                        "node2_switch_port": {"mode": "access", "vlan": 17},
                    },
                    {
                        "node1": "omega",
                        "node2": "fabric",
                        "node1_port": 0,
                        "node1_interface": "omega-eth0",
                        "node2_port": 2,
                        "node2_interface": "fabric-eth2",
                        "node2_switch_port": {"mode": "access", "vlan": 216},
                    },
                    {
                        "node1": "edge",
                        "node2": "fabric",
                        "node1_port": 0,
                        "node1_interface": "edge-eth0",
                        "node2_port": 24,
                        "node2_interface": "fabric-eth24",
                        "node2_switch_port": {
                            "mode": "trunk",
                            "allowed_vlans": [17, 216],
                        },
                        "node1_vlan_interfaces": [
                            {"vlan": 17, "ip": "10.17.0.1/24"},
                            {"vlan": 216, "ip": "10.216.0.1/24"},
                        ],
                    },
                ]
            },
            policy={
                "inter_vlan_default_action": "deny",
                "policies": [
                    {
                        "source": "alpha",
                        "destination": "omega",
                        "protocol": "tcp",
                        "port": 8443,
                        "action": "allow",
                    }
                ],
                "vlan_policies": [],
            },
        )
        engine = PermutationEngine(bundle)
        model = SemanticModel.build(bundle)
        self.assertEqual(model.vlans, {17, 216})
        self.assertEqual(model.host_vlans["alpha"], {17})
        result = engine.generate(
            [
                "ACCESS_VLAN_REASSIGN",
                "TRUNK_VLAN_REMOVE",
                "HOST_GATEWAY_WRONG",
                "POLICY_ACTION_FLIP",
                "POLICY_PORT_RESTRICTION_REMOVE",
            ]
        )
        names = {mutation.rule for mutation in result.mutations}
        self.assertEqual(
            names,
            {
                "ACCESS_VLAN_REASSIGN",
                "TRUNK_VLAN_REMOVE",
                "HOST_GATEWAY_WRONG",
                "POLICY_ACTION_FLIP",
                "POLICY_PORT_RESTRICTION_REMOVE",
            },
        )
        for mutation in result.mutations:
            validate_bundle(engine.apply(mutation))

    def test_patch_precondition_detects_changed_baseline(self):
        engine = PermutationEngine.from_directory(ROOT / "config" / "small network")
        result = engine.generate(["ACCESS_VLAN_REASSIGN"], max_per_rule=1)
        mutation = result.mutations[0]
        changed = engine.baseline.clone()
        changed.network["name"] = "changed-name"
        with self.assertRaises(ValueError):
            mutation.apply(changed)

    def test_generated_manifest_is_json_serializable(self):
        engine = PermutationEngine.from_directory(ROOT / "config" / "small network")
        result = engine.generate(max_per_rule=1)
        encoded = json.dumps(result.to_dict())
        self.assertIn("baseline_hash", encoded)
        self.assertIn("mutations", encoded)


def small_with_protocol_services() -> ConfigBundle:
    bundle = ConfigBundle.load(ROOT / "config" / "small network")
    bundle.network["protocol_services"] = {
        "mdns_reflector": {
            "router": "router1",
            "vlans": [10, 20],
            "reflect_filters": ["_ipp._tcp.local"],
        },
        "upnp": {
            "router": "router1",
            "secure_mode": True,
            "permissions": [
                {"action": "allow", "vlan": 10, "external_ports": "48080-48081",
                 "internal_ports": "47080"},
                {"action": "deny", "vlan": None, "external_ports": "0-65535",
                 "internal_ports": "0-65535"},
            ],
        },
        "igmp_snooping": {"switches": ["s1"], "flood_hosts": []},
        "igmp_proxy": {
            "router": "router1",
            "upstream_vlan": 20,
            "downstream": [{"vlan": 10, "whitelist": ["239.252.3.1/32"]}],
        },
        "nat_reflection": [
            {"router": "router1", "protocol": "tcp", "external_port": 48080, "backend": "nas1",
             "backend_port": 8000, "source_vlans": [10]},
        ],
    }
    return bundle


class ProtocolServiceDiscoveryTests(unittest.TestCase):
    def test_repository_configs_have_no_protocol_services_and_stable_counts(self):
        # Pinned to the counts documented in permutation_engine/README.md.
        for name, count in (("small network", 128), ("medium network", 192),
                            ("large network", 581)):
            with self.subTest(name=name):
                engine = PermutationEngine.from_directory(ROOT / "config" / name)
                self.assertFalse(engine.model.has_protocol_services)
                self.assertIsNone(engine.model.mdns_reflector)
                self.assertEqual(engine.model.nat_reflections, [])
                self.assertEqual(len(engine.generate().mutations), count)

    def test_section_is_discovered_with_patchable_paths(self):
        bundle = small_with_protocol_services()
        model = SemanticModel.build(bundle)
        self.assertTrue(model.has_protocol_services)

        mdns = model.mdns_reflector
        self.assertEqual((mdns.router, mdns.vlans, mdns.reflect_filters),
                         ("router1", (10, 20), ("_ipp._tcp.local",)))

        upnp = model.upnp
        self.assertIs(upnp.secure_mode, True)
        self.assertEqual([(p.action, p.vlan) for p in upnp.permissions],
                         [("allow", 10), ("deny", None)])

        self.assertEqual(model.igmp_snooping.switches, ("s1",))
        self.assertEqual(model.igmp_snooping.flood_hosts, ())
        self.assertEqual(model.igmp_proxy.upstream_vlan, 20)
        self.assertEqual(model.igmp_proxy.downstream_vlans, (10,))
        self.assertEqual(model.igmp_proxy.downstream[0].whitelist, ("239.252.3.1/32",))

        nat = model.nat_reflections[0]
        self.assertEqual((nat.protocol, nat.external_port, nat.backend,
                          nat.backend_port, nat.source_vlans),
                         ("tcp", 48080, "nas1", 8000, (10,)))

        # Every ref path must resolve to the object it was discovered from.
        from permutation_engine.patch import _get_value
        document = bundle.network
        section = document["protocol_services"]
        self.assertIs(_get_value(document, mdns.path), section["mdns_reflector"])
        self.assertIs(_get_value(document, upnp.permissions[1].path),
                      section["upnp"]["permissions"][1])
        self.assertIs(_get_value(document, model.igmp_snooping.path), section["igmp_snooping"])
        self.assertIs(_get_value(document, model.igmp_proxy.downstream[0].path),
                      section["igmp_proxy"]["downstream"][0])
        self.assertIs(_get_value(document, nat.path), section["nat_reflection"][0])

    def test_missing_filter_list_means_unfiltered(self):
        bundle = small_with_protocol_services()
        del bundle.network["protocol_services"]["mdns_reflector"]["reflect_filters"]
        self.assertIsNone(SemanticModel.build(bundle).mdns_reflector.reflect_filters)

    def test_malformed_entries_are_skipped_not_raised(self):
        bundle = small_with_protocol_services()
        section = bundle.network["protocol_services"]
        section["upnp"]["permissions"].insert(0, {"action": "maybe"})
        section["upnp"]["secure_mode"] = "yes"
        section["igmp_proxy"]["downstream"].append({"vlan": "30"})
        section["nat_reflection"].append("not-an-object")
        model = SemanticModel.build(bundle)
        # Indexes still point at the original list positions.
        self.assertEqual([p.index for p in model.upnp.permissions], [1, 2])
        self.assertIsNone(model.upnp.secure_mode)
        self.assertEqual(model.igmp_proxy.downstream_vlans, (10,))
        self.assertEqual(len(model.nat_reflections), 1)

        bundle.network["protocol_services"] = []
        self.assertFalse(SemanticModel.build(bundle).has_protocol_services)

    def test_section_does_not_change_existing_rule_output(self):
        plain = PermutationEngine.from_directory(ROOT / "config" / "small network")
        extended = PermutationEngine(small_with_protocol_services())
        self.assertNotEqual(plain.baseline_hash, extended.baseline_hash)
        from permutation_engine.rules import RULES
        legacy = [rule.name for rule in RULES if rule.name not in PROTOCOL_RULES]
        self.assertEqual(len(legacy), 22)
        self.assertEqual(
            [(m.rule, m.operations) for m in plain.generate(legacy).mutations],
            [(m.rule, m.operations) for m in extended.generate(legacy).mutations],
        )

    def test_vlan_and_host_helpers(self):
        model = SemanticModel.build(small_with_protocol_services())
        self.assertEqual(str(model.vlan_subnet(10)), "192.168.1.0/24")
        self.assertIsNone(model.vlan_subnet(999))
        self.assertEqual(model.vlan_gateway(20).vlan, 20)
        port = model.access_port_for_host("guest1")
        self.assertEqual((port.switch_name, port.vlan), ("s1", 30))
        self.assertIsNone(model.access_port_for_host("router1"))


class ProtocolServiceValidationTests(unittest.TestCase):
    def assertRejected(self, mutate, *fragments):
        bundle = small_with_protocol_services()
        mutate(bundle.network["protocol_services"])
        with self.assertRaises(ConfigValidationError) as caught:
            validate_bundle(bundle)
        message = "; ".join(caught.exception.errors)
        for fragment in fragments:
            self.assertIn(fragment, message)
        self.assertTrue(all(error.startswith("protocol_services.")
                            for error in caught.exception.errors), message)

    def test_complete_section_is_valid(self):
        validate_bundle(small_with_protocol_services())

    def test_each_section_is_optional(self):
        for name in ("mdns_reflector", "upnp", "igmp_snooping", "igmp_proxy", "nat_reflection"):
            with self.subTest(section=name):
                bundle = small_with_protocol_services()
                del bundle.network["protocol_services"][name]
                validate_bundle(bundle)
        bundle = small_with_protocol_services()
        bundle.network["protocol_services"] = {}
        validate_bundle(bundle)

    def test_unknown_keys_are_rejected(self):
        self.assertRejected(lambda s: s.update(mdns_reflecter={}), "unknown section: mdns_reflecter")
        self.assertRejected(lambda s: s["upnp"].update(secure=True), "upnp: unknown field: secure")
        self.assertRejected(lambda s: s["upnp"]["permissions"][0].update(subnet="x"),
                            "permissions[0]: unknown field: subnet")
        self.assertRejected(lambda s: s["nat_reflection"][0].pop("router"),
                            "nat_reflection[0]: missing required field: router")

    def test_section_must_be_an_object(self):
        bundle = small_with_protocol_services()
        bundle.network["protocol_services"] = []
        with self.assertRaisesRegex(ConfigValidationError, "section: must be an object"):
            validate_bundle(bundle)

    def test_routers_and_vlans_must_exist_and_be_routed(self):
        self.assertRejected(lambda s: s["mdns_reflector"].update(router="s1"), "must name a router node")
        self.assertRejected(lambda s: s["mdns_reflector"].update(vlans=[10, 99]), "vlan 99 is not routed by router1")
        self.assertRejected(lambda s: s["igmp_proxy"].update(upstream_vlan="20"), "vlan must be an integer")
        self.assertRejected(lambda s: s["upnp"]["permissions"][0].update(vlan=5000), "vlan must be an integer")
        self.assertRejected(lambda s: s["nat_reflection"][0].update(source_vlans=[]),
                            "source_vlans: must be a list of at least 1")

    def test_mdns_reflector_rules(self):
        self.assertRejected(lambda s: s["mdns_reflector"].update(vlans=[10]), "at least 2 vlan")
        self.assertRejected(lambda s: s["mdns_reflector"].update(vlans=[10, 10]), "vlan ids must be unique")
        self.assertRejected(lambda s: s["mdns_reflector"].update(reflect_filters=[]), "at least 1 nonempty")
        self.assertRejected(lambda s: s["mdns_reflector"].update(reflect_filters=["ipp.tcp"]),
                            "invalid DNS-SD service type")
        bundle = small_with_protocol_services()
        bundle.network["protocol_services"]["mdns_reflector"]["reflect_filters"] = ["_ipp._tcp", "_ssh._tcp.local"]
        validate_bundle(bundle)

    def test_upnp_rules(self):
        self.assertRejected(lambda s: s["upnp"].update(secure_mode="yes"), "secure_mode must be a boolean")
        self.assertRejected(lambda s: s["upnp"].update(permissions=[]), "permissions: must be a nonempty list")
        self.assertRejected(lambda s: s["upnp"]["permissions"][0].update(action="permit"), "allow or deny")
        for spec in ("80-", "9-1", "70000", 80):
            with self.subTest(spec=spec):
                self.assertRejected(lambda s: s["upnp"]["permissions"][0].update(external_ports=spec),
                                    "permissions[0].external_ports")

    def test_igmp_snooping_rules(self):
        self.assertRejected(lambda s: s["igmp_snooping"].update(switches=[]), "at least 1")
        self.assertRejected(lambda s: s["igmp_snooping"].update(switches=["router1"]), "not a switch node")
        self.assertRejected(lambda s: s["igmp_snooping"].update(flood_hosts=["router1"]),
                            "host with exactly one access port")
        self.assertRejected(lambda s: s["igmp_snooping"].update(flood_hosts=["guest1", "guest1"]),
                            "entries must be unique")
        bundle = small_with_protocol_services()
        bundle.network["protocol_services"]["igmp_snooping"]["flood_hosts"] = ["guest1"]
        validate_bundle(bundle)

    def test_igmp_proxy_rules(self):
        self.assertRejected(lambda s: s["igmp_proxy"].update(downstream=[]), "downstream: must be a nonempty list")
        self.assertRejected(lambda s: s["igmp_proxy"]["downstream"].append({"vlan": 20}),
                            "cannot be both upstream and downstream")
        self.assertRejected(lambda s: s["igmp_proxy"]["downstream"].append({"vlan": 10}),
                            "duplicate downstream vlan: 10")
        self.assertRejected(lambda s: s["igmp_proxy"]["downstream"][0].update(whitelist=["10.0.0.0/8"]),
                            "not an IPv4 multicast range")
        self.assertRejected(lambda s: s["igmp_proxy"]["downstream"][0].update(whitelist=["239.252.3.1/16"]),
                            "invalid IPv4 network")

    def test_nat_reflection_rules(self):
        self.assertRejected(lambda s: s.update(nat_reflection={}), "nat_reflection: must be a list")
        self.assertRejected(lambda s: s["nat_reflection"][0].update(protocol="icmp"), "tcp or udp")
        self.assertRejected(lambda s: s["nat_reflection"][0].update(external_port=0), "external_port must be")
        self.assertRejected(lambda s: s["nat_reflection"][0].update(backend="ghost"), "backend must name a host")
        self.assertRejected(lambda s: s["nat_reflection"][0].update(backend_port=8001),
                            "nas1 does not declare a tcp service on port 8001")
        self.assertRejected(lambda s: s["nat_reflection"].append(dict(s["nat_reflection"][0])),
                            "duplicate external listener tcp/48080 on router1")
        bundle = small_with_protocol_services()
        bundle.network["protocol_services"]["nat_reflection"] = []
        validate_bundle(bundle)

    def test_engine_rejects_invalid_baseline(self):
        bundle = small_with_protocol_services()
        bundle.network["protocol_services"]["upnp"]["secure_mode"] = None
        with self.assertRaises(ConfigValidationError):
            PermutationEngine(bundle)


PROTOCOL_RULES = (
    "MDNS_REFLECTOR_SCOPE_LEAK", "MDNS_SERVICE_FILTER_LEAK",
    "UPNP_UNTRUSTED_CLIENT_MAPPING", "UPNP_THIRD_PARTY_MAPPING",
    "IGMP_NONMEMBER_FLOOD", "IGMP_INTERVLAN_FORWARD_LEAK",
    "HAIRPIN_SOURCE_SCOPE_BYPASS", "HAIRPIN_WRONG_BACKEND",
)


def add_service(bundle: ConfigBundle, host: str, port: int) -> None:
    node = next(n for n in bundle.network["nodes"] if n["name"] == host)
    node.setdefault("services", []).append({"name": f"alt-{port}", "protocol": "tcp", "port": port})


class ProtocolRuleTests(unittest.TestCase):
    def generate(self, bundle: ConfigBundle, *rules: str):
        engine = PermutationEngine(bundle)
        result = engine.generate(list(rules))
        self.assertEqual(result.rejected_candidates, 0)
        return engine, result.mutations

    def section_after(self, engine, mutation):
        return engine.apply(mutation).network["protocol_services"]

    def test_rules_are_registered_with_protocol_categories(self):
        from permutation_engine.rules import RULES_BY_NAME
        categories = {name: RULES_BY_NAME[name].category for name in PROTOCOL_RULES}
        self.assertEqual(set(categories.values()), {"mdns", "upnp", "multicast", "nat"})

    def test_protocol_rules_do_nothing_without_the_section(self):
        engine = PermutationEngine.from_directory(ROOT / "config" / "large network")
        result = engine.generate(list(PROTOCOL_RULES))
        self.assertEqual((result.mutations, result.rejected_candidates), ([], 0))

    def test_every_mutation_applies_validates_and_round_trips(self):
        bundle = small_with_protocol_services()
        add_service(bundle, "printer1", 8000)
        engine = PermutationEngine(bundle)
        original = engine.baseline_hash
        result = engine.generate(list(PROTOCOL_RULES))
        self.assertEqual({m.rule for m in result.mutations}, set(PROTOCOL_RULES))
        self.assertEqual(result.rejected_candidates, 0)
        loaded = GenerationResult.from_dict(json.loads(json.dumps(result.to_dict())))
        for mutation in loaded.mutations:
            with self.subTest(mutation=mutation.id):
                validate_bundle(engine.apply(mutation))
                self.assertTrue(all(op["file"] == "network.json" for op in mutation.operations))
                self.assertTrue(all("expect" in op for op in mutation.operations))
        self.assertEqual(engine.baseline.baseline_hash(), original)

    def test_stale_protocol_section_fails_patch_precondition(self):
        from permutation_engine.patch import PatchError, apply_operations
        engine, mutations = self.generate(small_with_protocol_services(), "MDNS_REFLECTOR_SCOPE_LEAK")
        changed = engine.baseline.clone()
        changed.network["protocol_services"]["mdns_reflector"]["vlans"] = [10, 30]
        with self.assertRaisesRegex(PatchError, "precondition failed"):
            apply_operations(changed, mutations[0].operations)

    def test_mdns_reflector_scope_leak(self):
        engine, mutations = self.generate(small_with_protocol_services(), "MDNS_REFLECTOR_SCOPE_LEAK")
        self.assertEqual([m.metadata["added_vlan"] for m in mutations], [30])
        self.assertEqual(self.section_after(engine, mutations[0])["mdns_reflector"]["vlans"], [10, 20, 30])

    def test_mdns_service_filter_leak(self):
        engine, mutations = self.generate(small_with_protocol_services(), "MDNS_SERVICE_FILTER_LEAK")
        self.assertEqual(len(mutations), 1)
        self.assertNotIn("reflect_filters", self.section_after(engine, mutations[0])["mdns_reflector"])
        bundle = small_with_protocol_services()
        del bundle.network["protocol_services"]["mdns_reflector"]["reflect_filters"]
        self.assertEqual(self.generate(bundle, "MDNS_SERVICE_FILTER_LEAK")[1], [])

    def test_upnp_untrusted_client_mapping(self):
        engine, mutations = self.generate(small_with_protocol_services(), "UPNP_UNTRUSTED_CLIENT_MAPPING")
        self.assertEqual([m.metadata["added_vlan"] for m in mutations], [20, 30])
        permissions = self.section_after(engine, mutations[1])["upnp"]["permissions"]
        self.assertEqual([(p["action"], p["vlan"]) for p in permissions],
                         [("allow", 30), ("allow", 10), ("deny", None)])
        self.assertEqual(permissions[0]["external_ports"], "48080-48081")

    def test_upnp_allow_lands_before_a_vlan_specific_deny(self):
        bundle = small_with_protocol_services()
        permissions = bundle.network["protocol_services"]["upnp"]["permissions"]
        permissions.insert(0, {"action": "deny", "vlan": 30, "external_ports": "0-65535",
                               "internal_ports": "0-65535"})
        engine, mutations = self.generate(bundle, "UPNP_UNTRUSTED_CLIENT_MAPPING")
        leak = next(m for m in mutations if m.metadata["added_vlan"] == 30)
        self.assertEqual(leak.metadata["inserted_index"], 0)
        first = self.section_after(engine, leak)["upnp"]["permissions"][0]
        self.assertEqual((first["action"], first["vlan"]), ("allow", 30))

    def test_upnp_allow_any_client_leaves_nothing_to_broaden(self):
        bundle = small_with_protocol_services()
        bundle.network["protocol_services"]["upnp"]["permissions"][0]["vlan"] = None
        self.assertEqual(self.generate(bundle, "UPNP_UNTRUSTED_CLIENT_MAPPING")[1], [])

    def test_upnp_third_party_mapping(self):
        engine, mutations = self.generate(small_with_protocol_services(), "UPNP_THIRD_PARTY_MAPPING")
        self.assertEqual(len(mutations), 1)
        self.assertIs(self.section_after(engine, mutations[0])["upnp"]["secure_mode"], False)
        bundle = small_with_protocol_services()
        bundle.network["protocol_services"]["upnp"]["secure_mode"] = False
        self.assertEqual(self.generate(bundle, "UPNP_THIRD_PARTY_MAPPING")[1], [])

    def test_igmp_nonmember_flood(self):
        bundle = small_with_protocol_services()
        bundle.network["protocol_services"]["igmp_snooping"]["flood_hosts"] = ["guest1"]
        engine, mutations = self.generate(bundle, "IGMP_NONMEMBER_FLOOD")
        hosts = [m.metadata["host"] for m in mutations]
        self.assertNotIn("guest1", hosts)
        self.assertEqual(len(hosts), 7)
        laptop = next(m for m in mutations if m.metadata["host"] == "laptop1")
        self.assertEqual(self.section_after(engine, laptop)["igmp_snooping"]["flood_hosts"],
                         ["guest1", "laptop1"])

    def test_igmp_intervlan_forward_leak_copies_whitelist(self):
        engine, mutations = self.generate(small_with_protocol_services(), "IGMP_INTERVLAN_FORWARD_LEAK")
        self.assertEqual([m.metadata["added_vlan"] for m in mutations], [30])
        downstream = self.section_after(engine, mutations[0])["igmp_proxy"]["downstream"]
        self.assertEqual(downstream[-1], {"vlan": 30, "whitelist": ["239.252.3.1/32"]})

    def test_hairpin_source_scope_bypass(self):
        engine, mutations = self.generate(small_with_protocol_services(), "HAIRPIN_SOURCE_SCOPE_BYPASS")
        self.assertEqual([m.metadata["added_vlan"] for m in mutations], [20, 30])
        self.assertEqual(self.section_after(engine, mutations[1])["nat_reflection"][0]["source_vlans"], [10, 30])

    def test_hairpin_wrong_backend_prefers_same_vlan_service_hosts(self):
        bundle = small_with_protocol_services()
        self.assertEqual(self.generate(bundle, "HAIRPIN_WRONG_BACKEND")[1], [])
        add_service(bundle, "camera1", 8000)   # vlan 30
        add_service(bundle, "printer1", 8000)  # vlan 20, same as nas1
        engine, mutations = self.generate(bundle, "HAIRPIN_WRONG_BACKEND")
        self.assertEqual([m.metadata["to_backend"] for m in mutations], ["printer1", "camera1"])
        self.assertEqual(self.section_after(engine, mutations[0])["nat_reflection"][0]["backend"], "printer1")


if __name__ == "__main__":
    unittest.main()
