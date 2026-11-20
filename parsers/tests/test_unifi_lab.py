from pathlib import Path
import unittest

from parsers.common import ParseError
from parsers.unifi import load_export
from parsers.unifi_lab import LabPolicy


SAMPLE = Path(__file__).resolve().parents[2] / "examples" / "unifi-sample-export" / "zone-based"
WITNESS = "02:00:00:00:00:10"
OTHER_CLIENT = "02:00:00:00:00:20"


def rule(index, action, **kwargs):
    return {
        "index": index,
        "name": f"Policy {index}",
        "action": action,
        "source": {"zone_id": "z-internal"},
        "destination": {"zone_id": "z-internal"},
        **kwargs,
    }


class LabPolicyTests(unittest.TestCase):
    def policy(self, *rules, groups=()):
        export, _ = load_export(SAMPLE)
        export["firewall_policy"] = list(rules)
        export["firewallgroup"].extend(groups)
        return LabPolicy(export)

    def decide(self, policy, **kwargs):
        return policy.decide(1, "192.168.1.250", 20, "192.168.20.250", 47880, **kwargs)

    def test_realized_test_address_matches_ordered_ip_policy(self):
        policy = self.policy(
            rule(2, "BLOCK"),
            rule(1, "ALLOW", source={"zone_id": "z-internal", "matching_target": "IP",
                                    "ips": ["192.168.1.248/30"]}),
        )
        decision = self.decide(policy)
        self.assertEqual(decision["action"], "allow")
        self.assertIn("#1", decision["origin"])

    def test_unrelated_unsupported_rule_does_not_block_first_match(self):
        policy = self.policy(
            rule(1, "ALLOW", source={"zone_id": "z-hotspot", "matching_target": "REGION"}),
            rule(2, "BLOCK"),
        )
        self.assertEqual(self.decide(policy)["action"], "deny")

    def test_relevant_unsupported_rule_stops_evaluation(self):
        policy = self.policy(
            rule(1, "BLOCK", source={"zone_id": "z-internal", "matching_target": "REGION"}),
            rule(2, "ALLOW"),
        )
        decision = self.decide(policy)
        self.assertEqual(decision["action"], "unknown")
        self.assertIn("#1", decision["origin"])
        self.assertIn("REGION", decision["reason"])

    def test_real_export_client_and_source_port_shapes(self):
        policy = self.policy(
            rule(1, "ALLOW", source={"zone_id": "z-internal", "matching_target": "CLIENT",
                                    "client_macs": [OTHER_CLIENT], "port_matching_type": "SPECIFIC", "port": "8581"}),
            rule(2, "BLOCK"),
        )
        self.assertEqual(self.decide(policy, source_mac=WITNESS)["action"], "deny")
        self.assertEqual(self.decide(policy)["action"], "unknown")
        self.assertIn("source ports", self.decide(policy, source_mac=OTHER_CLIENT)["reason"])

    def test_singular_port_object_reference(self):
        policy = self.policy(
            rule(1, "ALLOW", destination={"zone_id": "z-internal", "port_matching_type": "OBJECT",
                                         "port_group_id": "witness-ports"}),
            rule(2, "BLOCK"),
            groups=({"_id": "witness-ports", "group_type": "port-group", "group_members": ["47880", "47881-47885"]},),
        )
        self.assertEqual(self.decide(policy)["action"], "allow")
        self.assertEqual(policy.decide(1, "192.168.1.250", 20, "192.168.20.250", 47886)["action"], "deny")

    def test_disabled_and_non_new_and_non_tcp_rules_are_skipped(self):
        policy = self.policy(
            rule(1, "ALLOW", enabled=False),
            rule(2, "ALLOW", connection_state_type="RESPOND_ONLY"),
            rule(3, "ALLOW", connection_state_type="CUSTOM", connection_states=["RELATED", "ESTABLISHED"]),
            rule(4, "ALLOW", ip_version="IPV6"),
            rule(5, "ALLOW", protocol="udp"),
            rule(6, "ALLOW", destination={"zone_id": "z-hotspot"}),
        )
        self.assertEqual(self.decide(policy)["action"], "deny")
        self.assertIsNone(self.decide(policy)["origin"])

    def test_conflicting_orders_are_unknown(self):
        self.assertEqual(self.decide(self.policy(rule(1, "ALLOW"), rule(1, "BLOCK")))["action"], "unknown")
        self.assertEqual(self.decide(self.policy(rule(1, "ALLOW"), rule(None, "BLOCK")))["action"], "unknown")
        self.assertEqual(self.decide(self.policy(rule(1, "ALLOW"), rule(1, "ALLOW")))["action"], "allow")

    def test_invalid_probe_addresses_and_missing_policy_are_refused(self):
        policy = self.policy(rule(1, "ALLOW"))
        with self.assertRaisesRegex(ValueError, "test host address"):
            policy.decide(1, "192.168.1.1", 20, "192.168.20.250", 47880)
        with self.assertRaisesRegex(ValueError, "test host address"):
            policy.decide(1, "192.168.1.250", 20, "203.0.113.42", 47880)
        with self.assertRaisesRegex(ParseError, "populated zone-based"):
            self.policy()

    def test_same_vlan_excluded_from_scope(self):
        policy = self.policy(rule(1, "ALLOW"))
        decision = policy.decide(1, "192.168.1.250", 1, "192.168.1.249", 47880)
        self.assertEqual(decision["action"], "unknown")
        self.assertIn("Same-VLAN", decision["reason"])
