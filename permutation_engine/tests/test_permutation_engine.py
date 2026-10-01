from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from permutation_engine import ConfigBundle, PermutationEngine, SemanticModel, validate_bundle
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


if __name__ == "__main__":
    unittest.main()
