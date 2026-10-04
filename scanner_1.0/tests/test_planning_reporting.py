import copy
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from planning import ConfigBundle, make_plan, vlan_action
from reporting import build_report, segmentation_targets

ROOT = Path(__file__).resolve().parents[2]
SMALL = ROOT / "config" / "small network"


class PlanTests(unittest.TestCase):
    def test_small_plan_reserves_addresses_and_preserves_intent(self):
        plan = make_plan(SMALL)
        self.assertEqual(plan["observer_switch"], "s1")
        self.assertEqual([s["vlan"] for s in plan["sources"]], [10, 20, 30])
        self.assertEqual(plan["sources"][0]["address"], "192.168.1.254/24")
        self.assertEqual(plan["tcp_ports"], [8000, 8081, 9100])
        self.assertEqual(plan["baseline_hash"], ConfigBundle.load(SMALL).baseline_hash())

    def test_observer_address_avoids_existing_hosts(self):
        bundle = ConfigBundle.load(SMALL)
        bundle.network["nodes"][0]["ip"] = "192.168.1.254/24"
        with tempfile.TemporaryDirectory() as folder:
            bundle.write(folder)
            self.assertEqual(make_plan(folder)["sources"][0]["address"], "192.168.1.253/24")

    def test_separate_l2_segments_require_explicit_subset(self):
        medium = ROOT / "config" / "medium network"
        with self.assertRaisesRegex(ValueError, "No single switch"):
            make_plan(medium)
        plan = make_plan(medium, vlans=[30, 40])
        self.assertEqual(plan["observer_switch"], "s2")

    def test_tcp_protocol_port_and_first_match_precedence(self):
        policy = {"inter_vlan_default_action": "deny", "vlan_policies": [
            {"source_vlan": 10, "destination_vlan": 20, "protocol": "udp", "action": "allow"},
            {"source_vlan": 10, "destination_vlan": 20, "protocol": "tcp", "port": 8000, "action": "deny"},
            {"source_vlan": 10, "destination_vlan": 20, "protocol": "any", "action": "allow"}]}
        self.assertEqual(vlan_action(policy, 10, 20, 8000), "deny")
        self.assertEqual(vlan_action(policy, 10, 20, 9100), "allow")
        self.assertEqual(vlan_action(policy, 20, 10, 8000), "deny")
        self.assertEqual(vlan_action({}, 20, 10, 8000), "allow")


def row(source_vlan=10, outcome="connected", ip="192.168.2.10", port=8000):
    return {"source": f"scan{source_vlan}", "source_vlan": source_vlan,
            "destination": ip, "destination_vlan": 20, "port": port,
            "protocol": "tcp", "outcome": outcome}


def result(mode, observations):
    return {"mode": mode, "source": {"name": "scan10"}, "observations": observations, "neighbors": [], "errors": []}


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.plan = make_plan(SMALL)

    def test_frozen_deny_reports_unexpected_connection(self):
        observed = result("segmentation", [row(source_vlan=30)])
        report = build_report(self.plan, [], [observed])
        self.assertEqual(report["records"][0]["verdict"], "unexpected_reachability")
        self.assertEqual(report["records"][0]["expected"], "deny")

    def test_timeout_needs_local_control_and_does_not_claim_firewall_cause(self):
        observed = result("segmentation", [row(source_vlan=30, outcome="timeout")])
        missing_control = build_report(self.plan, [], [observed])
        self.assertEqual(missing_control["records"][0]["verdict"], "inconclusive")
        control = result("inventory", [row(source_vlan=20)])
        with_control = build_report(self.plan, [control], [observed])
        self.assertEqual(with_control["records"][0]["verdict"], "consistent_with_deny")

    def test_healthy_allowed_service_failure_is_a_mismatch(self):
        control = result("inventory", [row(source_vlan=20)])
        observed = result("segmentation", [row(outcome="timeout")])
        self.assertEqual(build_report(self.plan, [control], [observed])["records"][0]["verdict"], "unexpected_unreachability")

    def test_probe_error_is_inconclusive_even_with_healthy_service(self):
        control = result("inventory", [row(source_vlan=20)])
        observed = result("segmentation", [row(outcome="probe_error")])
        self.assertEqual(build_report(self.plan, [control], [observed])["records"][0]["verdict"], "inconclusive")

    def test_discovered_services_added_but_router_input_is_not_scored(self):
        before = copy.deepcopy(self.plan)
        control = result("inventory", [row(source_vlan=20, ip="192.168.2.99"),
                                       row(source_vlan=20, ip="192.168.2.1")])
        targets = segmentation_targets(self.plan, [control])
        self.assertTrue(any(t["ip"] == "192.168.2.99" for t in targets))
        self.assertFalse(any(t["ip"] == "192.168.2.1" for t in targets))
        self.assertTrue(any(t["ip"] == "192.168.3.10" for t in targets))
        self.assertEqual(self.plan, before)


if __name__ == "__main__":
    unittest.main()
